package org.kysecurity.vault.account

import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile
import java.time.Instant
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okio.Buffer
import okio.BufferedSink
import okio.BufferedSource
import org.kysecurity.vault.model.JSON

/** A body written piece by piece, so a large upload does not sit in memory. */
class StreamBody(val length: Long, val write: (OutputStream) -> Unit) {
    override fun toString() = "StreamBody"
}

/** Holds tokens and hashes: it has no text form, so it can't end up in a log. */
class HTTPRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray? = null,
    val timeoutSeconds: Long = 120,
    /** The largest answer that is any use, in bytes. */
    val maxReply: Long = Long.MAX_VALUE,
    /** The answer is encrypted, so it may pass through a file on its way into the memory. */
    val isSealed: Boolean = false,
    val stream: StreamBody? = null,
) {
    fun header(name: String, value: String) = HTTPRequest(method, url, headers + (name to value), body, timeoutSeconds, maxReply, isSealed, stream)

    fun body(type: String, body: ByteArray) =
        HTTPRequest(method, url, headers + ("Content-Type" to type), body, timeoutSeconds, maxReply, isSealed, null)

    fun body(type: String, stream: StreamBody) =
        HTTPRequest(method, url, headers + ("Content-Type" to type), null, timeoutSeconds, maxReply, isSealed, stream)

    fun timeout(seconds: Long) = HTTPRequest(method, url, headers, body, seconds, maxReply, isSealed, stream)

    override fun toString() = "HTTPRequest"
}

/** [date]: when the server says that it answered. */
class HTTPReply(val status: Int, val body: ByteArray, val date: Instant? = null) {
    val isSuccess: Boolean get() = status in 200..299
    internal val json: JSON by lazy { runCatching { JSON.parse(body) }.getOrDefault(JSON.Null) }

    /** A refusal in the server's words, short enough to show. */
    internal val message: String? get() =
        listOf(json["errorModel"]?.get("message"), json["message"], json["error_description"])
            .firstNotNullOfOrNull { it?.string?.ifBlank { null } }?.take(300)

    override fun toString() = "HTTPReply"
}

/** How requests leave the phone. Tests put their own server here. */
typealias Transport = suspend (HTTPRequest) -> HTTPReply

/** No cookies, no cache, no redirects: a redirect could carry a sign-in to another server. */
class HTTPClient(private val maxBody: Long = 100L * 1024 * 1024, client: OkHttpClient = OkHttpClient()) {
    private val client = client.newBuilder()
        .followRedirects(false).followSslRedirects(false)
        .connectTimeout(20, TimeUnit.SECONDS).readTimeout(20, TimeUnit.SECONDS).writeTimeout(20, TimeUnit.SECONDS)
        .build()

    suspend fun send(request: HTTPRequest): HTTPReply {
        val body = request.stream?.let(::StreamOnce)
            ?: request.body?.let(::Once)
            ?: if (request.method in setOf("POST", "PUT")) Once(ByteArray(0)) else null
        val call = try {
            val built = Request.Builder().url(request.url).method(request.method, body)
                .apply { request.headers.forEach(::header) }.build()
            client.newCall(built).apply { timeout().timeout(request.timeoutSeconds, TimeUnit.SECONDS) }
        } catch (_: IllegalArgumentException) {
            throw VaultError.NotAVault
        }
        return suspendCancellableCoroutine { waiting ->
            waiting.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) = waiting.resumeWithException(VaultError.Unreachable)

                override fun onResponse(call: Call, response: Response) {
                    val reply = try {
                        response.use { Result.success(HTTPReply(it.code, read(it, minOf(maxBody, request.maxReply), request.isSealed), it.headers.getInstant("Date"))) }
                    } catch (error: VaultError) {
                        Result.failure(error)
                    } catch (_: IOException) {
                        Result.failure(VaultError.Unreachable)
                    } catch (_: OutOfMemoryError) {
                        // On this thread nobody else would catch it, and the app would end.
                        Result.failure(TOO_LARGE)
                    }
                    reply.fold({ waiting.resume(it) }, waiting::resumeWithException)
                }
            })
        }
    }

    /** Given up as soon as it is too large, before it can fill the memory. */
    private fun read(response: Response, limit: Long, isSealed: Boolean): ByteArray {
        val source = response.body.source()
        val length = response.body.contentLength()
        if (length > limit) throw TOO_LARGE
        // A size known beforehand needs no second copy.
        if (length >= 0) return ByteArray(length.toInt()).also(source::readFully)
        if (isSealed) return readThroughFile(source, limit)
        val buffer = Buffer()
        while (source.read(buffer, 64 * 1024) != -1L) {
            if (buffer.size > limit) throw TOO_LARGE
        }
        return buffer.readByteArray()
    }

    /** Of an unknown size, and still in the memory only once. The file loses its name before anything is in it. */
    private fun readThroughFile(source: BufferedSource, limit: Long): ByteArray {
        val file = onDisk { File.createTempFile("answer", null) }
        try {
            return onDisk { RandomAccessFile(file, "rw") }.use { whole ->
                file.delete()
                val piece = ByteArray(64 * 1024)
                var size = 0L
                while (true) {
                    val count = source.read(piece)
                    if (count < 0) break
                    size += count
                    if (size > limit) throw TOO_LARGE
                    onDisk { whole.write(piece, 0, count) }
                }
                ByteArray(size.toInt()).also { onDisk { whole.seek(0); whole.readFully(it) } }
            }
        } finally {
            file.delete()
        }
    }

    private inline fun <T> onDisk(work: () -> T): T = try {
        work()
    } catch (_: IOException) {
        throw VaultError.Refused("There is not enough free space on this phone for this file.")
    }

    private companion object {
        val TOO_LARGE get() = VaultError.Refused("This is too large for the app.")
    }

    /** Never sent twice by itself: the first one may have arrived, and a new item would then exist twice. */
    private class Once(private val data: ByteArray) : RequestBody() {
        // The type comes with the headers.
        override fun contentType(): MediaType? = if (data.isEmpty()) "application/json".toMediaType() else null
        override fun contentLength() = data.size.toLong()
        override fun isOneShot() = true
        override fun writeTo(sink: BufferedSink) { sink.write(data) }
    }

    private class StreamOnce(private val stream: StreamBody) : RequestBody() {
        override fun contentType(): MediaType? = null
        override fun contentLength() = stream.length
        override fun isOneShot() = true
        override fun writeTo(sink: BufferedSink) { stream.write(sink.outputStream()) }
    }
}
