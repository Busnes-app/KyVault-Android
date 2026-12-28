package org.kysecurity.vault.tools

/** The lines of a list that is part of the app. Without it the app would be unsafe, so a build that lacks it stops. */
internal fun resourceLines(name: String): List<String> =
    checkNotNull(PasswordRecipe::class.java.getResourceAsStream("/org/kysecurity/vault/$name")) { "$name is missing" }
        .bufferedReader().useLines { lines -> lines.filter(String::isNotEmpty).toList() }
