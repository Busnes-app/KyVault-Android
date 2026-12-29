package org.kysecurity.vault

import java.time.Instant
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultFile
import org.kysecurity.vault.model.plain
import org.kysecurity.vault.model.vaultText
import org.kysecurity.vault.model.writeFields

// Files to import, made for the tests alone: the app itself writes none.

internal fun VaultFile.write(now: Instant = Instant.now()): ByteArray {
    val folders = entries.mapNotNull(VaultFile.Entry::folder).distinct()
    // The numbers only tie the items to the folders of this one file.
    fun id(folder: String) = "00000000-0000-4000-8000-%012d".format(folders.indexOf(folder) + 1)
    return JSON.of(
        "folders" to JSON.Arr(folders.map { JSON.of("id" to JSON.Text(id(it)), "name" to JSON.Text(it)) }),
        "items" to JSON.Arr(entries.map { entry ->
            val kind = entry.content.kind
            val start = JSON.of(
                "type" to JSON.Num(kind.number.toLong()), "organizationId" to JSON.Null,
                "folderId" to JSON.optional(entry.folder?.let(::id)), "favorite" to JSON.Bool(entry.favorite),
                "reprompt" to JSON.Num(if (entry.needsCheck) 1 else 0), "name" to JSON.Text(""), "notes" to JSON.Null,
            )
            var item = entry.content.plain().writeFields(start, ItemContent(kind), now, JSON::Text)
            val part = item[kind.field] as JSON.Obj
            // The checksum only means something next to an encrypted address.
            part["uris"]?.array?.let { uris ->
                item = item.with(kind.field, part.with("uris", JSON.Arr(uris.map { it.with("uriChecksum", null) })))
            }
            if (entry.isArchived) item.with("archivedDate", JSON.Text(now.vaultText)) else item
        }),
    ).data
}

/** The items of a test vault that belong to nobody else and are not in the trash. */
internal fun fileOf(vault: Vault): VaultFile {
    val own = vault.items.filter { it.organizationID == null && !it.isDeleted }
    val folders = vault.folders.associate { it.id to it.name }
    val entries = own.mapNotNull { item ->
        item.content?.let { VaultFile.Entry(it, folders[item.folderID], item.isFavorite, item.needsCheck, item.isArchived) }
    }
    return VaultFile(entries, own.size - entries.size)
}
