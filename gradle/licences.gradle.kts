import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

// Reads the licence of every library a build contains from its published POM. `checkLicences` fails on
// anything outside the list below and when contents.txt no longer says what is inside;
// `writeContents` renews that file. The project sets extra["shippedConfiguration"] before applying this.

val permissive = mapOf(
    "Apache-2.0" to Regex("""(the )?apache( software)? license,? version 2\.0|apache[- ]2\.0|the apache license, version 2\.0""", RegexOption.IGNORE_CASE),
    "MIT" to Regex("""(the )?mit( license)?|bouncy castle licence""", RegexOption.IGNORE_CASE),
    "BSD" to Regex("""(the )?(new )?bsd([- ][23][- ]clause)?( licen[cs]e)?""", RegexOption.IGNORE_CASE),
    "ISC" to Regex("""isc( license)?""", RegexOption.IGNORE_CASE),
)

val shipped = extra["shippedConfiguration"] as String
val listFile = layout.projectDirectory.file("src/main/res/raw/contents.txt").asFile.takeIf { it.parentFile.exists() }
    ?: layout.projectDirectory.file("contents.txt").asFile

fun Element.child(name: String): Element? =
    (0 until childNodes.length).map { childNodes.item(it) }.filterIsInstance<Element>().firstOrNull { it.tagName == name }

fun Element.text(name: String): String? = child(name)?.textContent?.trim()

fun pom(coordinates: String): Element {
    val file = configurations.detachedConfiguration(dependencies.create("$coordinates@pom")).apply { isTransitive = false }.singleFile
    return DocumentBuilderFactory.newInstance().apply { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
        .newDocumentBuilder().parse(file).documentElement
}

fun licences(coordinates: String): List<String> {
    val project = pom(coordinates)
    val own = project.child("licenses")?.let { list ->
        val nodes = list.getElementsByTagName("license")
        (0 until nodes.length).mapNotNull { (nodes.item(it) as Element).text("name") }
    }.orEmpty()
    if (own.isNotEmpty()) return own
    val parent = project.child("parent") ?: return emptyList()
    return licences("${parent.text("groupId")}:${parent.text("artifactId")}:${parent.text("version")}")
}

fun contents(): String {
    val refused = mutableListOf<String>()
    val lines = configurations.getByName(shipped).incoming.resolutionResult.allComponents
        .mapNotNull { it.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier }
        .map { "${it.group}:${it.module}:${it.version}" }.distinct().sorted()
        .map { module ->
            val names = licences(module)
            // A library under several licences may be taken under any one of them, but one
            // that is not on the list still needs a person to look at it.
            val known = names.map { name -> permissive.entries.firstOrNull { it.value.matches(name) }?.key }
            if (names.isEmpty() || null in known) refused += "$module: ${names.ifEmpty { listOf("no licence named") }}"
            "$module  ${known.joinToString(", ")}"
        }
    if (refused.isNotEmpty()) throw GradleException("Not a permissive licence this app accepts:\n" + refused.joinToString("\n"))
    return "Libraries inside the app and their licences. Written by ./gradlew writeContents.\n\n" + lines.joinToString("\n") + "\n"
}

tasks.register("checkLicences") {
    group = "verification"
    description = "Fails if a shipped library has a licence that is not permissive, or contents.txt is out of date."
    notCompatibleWithConfigurationCache("Resolves POM files while it runs.")
    doLast {
        if (!listFile.exists() || listFile.readText() != contents()) {
            throw GradleException("$listFile does not list what is inside. Run ./gradlew writeContents and look at the change.")
        }
    }
}

tasks.register("writeContents") {
    group = "verification"
    description = "Writes the list of shipped libraries and their licences."
    notCompatibleWithConfigurationCache("Resolves POM files while it runs.")
    doLast { listFile.writeText(contents()) }
}
