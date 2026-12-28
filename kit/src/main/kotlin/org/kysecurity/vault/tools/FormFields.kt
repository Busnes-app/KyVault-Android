package org.kysecurity.vault.tools

/** What an app or a web page tells about one of its text fields. */
data class FormField(
    /** Android's autofill hints and the words of HTML's `autocomplete`. */
    val hints: List<String> = emptyList(),
    /** HTML's `type`; null in an app. */
    val type: String? = null,
    /** Its name, ID and label, in no order. */
    val names: List<String> = emptyList(),
    val hidesText: Boolean = false,
    val takesEmail: Boolean = false,
)

/** Finds the fields of a sign-in form. What it does not know, it leaves alone. */
object FormFields {
    enum class Role { USERNAME, PASSWORD, CODE }

    /** One for each field, null for those that nothing goes into. */
    fun roles(fields: List<FormField>): List<Role?> {
        val roles = fields.mapTo(ArrayList(), ::role)
        val password = roles.indexOf(Role.PASSWORD)
        // Many forms do not name the field above the password in any way we know.
        if (password > 0 && Role.USERNAME !in roles.subList(0, password) && canBeAnything(fields[password - 1])) {
            roles[password - 1] = Role.USERNAME
        }
        return roles
    }

    /** For a field the person pointed at by hand. */
    fun roleAskedFor(field: FormField): Role = role(field) ?: if (hides(field)) Role.PASSWORD else Role.USERNAME

    private fun hides(field: FormField) = field.hidesText || field.type.equals("password", ignoreCase = true)

    private fun canBeAnything(field: FormField): Boolean =
        !hides(field) && isText(field) && field.hints.all { it.lowercase() in SAYS_NOTHING } && words(field).none { it in OTHER }

    private fun isText(field: FormField) = field.type?.lowercase() in setOf(null, "", "text", "email", "tel", "number", "password")

    private fun role(field: FormField): Role? {
        if (!isText(field)) return null
        val hints = field.hints.map(String::lowercase).filter { it !in SAYS_NOTHING && !it.startsWith("section-") }
        // What the page says outright counts, also when it is something nothing goes into.
        if (hints.isNotEmpty()) return hints.firstNotNullOfOrNull(HINTS::get)
        val words = words(field)
        return when {
            words.any { it in OTHER } -> null
            words.any { it in CODE } || "code" in words && words.any { it in CODE_KINDS } -> Role.CODE
            hides(field) -> if (words.any { it in NEW }) null else Role.PASSWORD
            field.takesEmail || field.type.equals("email", ignoreCase = true) || words.any { it in USER } -> Role.USERNAME
            else -> null
        }
    }

    /** `loginUserName` and `login_user-name` are the same three words, which also count joined in pairs. */
    private fun words(field: FormField): Set<String> = field.names.flatMapTo(HashSet()) { name ->
        val parts = name.replace(CAMEL, "$1 $2").lowercase().split(SEPARATORS).filter(String::isNotEmpty)
        parts + parts.zipWithNext { a, b -> a + b }
    }

    private val CAMEL = Regex("(\\p{Ll})(\\p{Lu})")
    private val SEPARATORS = Regex("[^\\p{L}\\p{Nd}]+")
    /** Android itself adds `passwordAuto` to every field that hides its text, which [FormField.hidesText] says already. */
    private val SAYS_NOTHING = setOf("", "on", "off", "webauthn", "passwordauto")
    private val HINTS = mapOf(
        "username" to Role.USERNAME, "email" to Role.USERNAME, "emailaddress" to Role.USERNAME,
        "password" to Role.PASSWORD, "current-password" to Role.PASSWORD,
        "one-time-code" to Role.CODE, "2faappotpcode" to Role.CODE,
    )
    private val USER = setOf("user", "username", "userid", "login", "loginid", "loginname", "email", "mail")
    private val CODE = setOf("otp", "totp", "2fa", "mfa", "twofactor", "onetimecode", "otpcode", "authenticator")
    private val CODE_KINDS = setOf("verification", "security", "auth", "authentication", "factor", "time")
    private val NEW = setOf("new", "newpassword", "confirm", "repeat", "retype", "again")

    /** Fields of other kinds, some of which hide what is typed. */
    private val OTHER = setOf(
        "search", "query", "captcha", "cvv", "cvc", "csc", "cardnumber", "iban", "ssn", "coupon", "voucher", "promo", "comment",
        "message", "city", "zip", "zipcode", "postcode", "firstname", "lastname", "fullname", "company",
    )
}
