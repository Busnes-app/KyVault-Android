package org.kysecurity.vault.model

/**
 * What an item is. [field] is the name of its part of an item, the same in both formats, and [fields] are its lines.
 * The order is the formats' numbering from 1, so it must not change.
 */
enum class ItemKind(internal val field: String, val fields: List<ItemField>) {
    LOGIN("login", listOf(
        ItemField("username", "Username", ItemField.Style.USERNAME),
        ItemField("password", "Password", ItemField.Style.PASSWORD),
        ItemField("totp", "Verification code key", ItemField.Style.SECRET),
    )),
    SECURE_NOTE("secureNote", emptyList()),
    CARD("card", listOf(
        ItemField("cardholderName", "Cardholder"),
        ItemField("number", "Number", ItemField.Style.NUMBER),
        ItemField("brand", "Brand"),
        ItemField("expMonth", "Expiry month", ItemField.Style.DIGITS),
        ItemField("expYear", "Expiry year", ItemField.Style.DIGITS),
        ItemField("code", "Security code", ItemField.Style.SECRET_DIGITS),
    )),
    IDENTITY("identity", listOf(
        ItemField("title", "Title"),
        ItemField("firstName", "First name"),
        ItemField("middleName", "Middle name"),
        ItemField("lastName", "Last name"),
        ItemField("username", "Username", ItemField.Style.USERNAME),
        ItemField("company", "Company"),
        ItemField("email", "Email", ItemField.Style.EMAIL),
        ItemField("phone", "Phone", ItemField.Style.PHONE),
        ItemField("address1", "Address"),
        ItemField("address2", "Address line 2"),
        ItemField("address3", "Address line 3"),
        ItemField("city", "City"),
        ItemField("state", "State or province"),
        ItemField("postalCode", "Postal code"),
        ItemField("country", "Country"),
        ItemField("ssn", "National ID number", ItemField.Style.SECRET),
        ItemField("passportNumber", "Passport number", ItemField.Style.SECRET),
        ItemField("licenseNumber", "Licence number", ItemField.Style.SECRET),
    )),
    SSH_KEY("sshKey", listOf(
        ItemField("privateKey", "Private key", ItemField.Style.SECRET),
        ItemField("publicKey", "Public key", ItemField.Style.CODE),
        ItemField("fingerprint", "Fingerprint", ItemField.Style.CODE),
    )),
    BANK_ACCOUNT("bankAccount", listOf(
        ItemField("bankName", "Bank"),
        ItemField("nameOnAccount", "Name on account"),
        ItemField("accountType", "Account type"),
        ItemField("accountNumber", "Account number", ItemField.Style.NUMBER),
        ItemField("routingNumber", "Routing number", ItemField.Style.DIGITS),
        ItemField("branchNumber", "Branch number", ItemField.Style.DIGITS),
        ItemField("pin", "PIN", ItemField.Style.SECRET_DIGITS),
        ItemField("swiftCode", "SWIFT code", ItemField.Style.CODE),
        ItemField("iban", "IBAN", ItemField.Style.CODE),
        ItemField("bankContactPhone", "Bank phone", ItemField.Style.PHONE),
    )),
    DRIVERS_LICENSE("driversLicense", listOf(
        ItemField("firstName", "First name"),
        ItemField("middleName", "Middle name"),
        ItemField("lastName", "Last name"),
        ItemField("dateOfBirth", "Date of birth"),
        ItemField("licenseNumber", "Licence number", ItemField.Style.SECRET),
        ItemField("licenseClass", "Class"),
        ItemField("issuingCountry", "Issuing country"),
        ItemField("issuingState", "Issuing state"),
        ItemField("issuingAuthority", "Issuing authority"),
        ItemField("issueDate", "Issued"),
        ItemField("expirationDate", "Expires"),
    )),
    PASSPORT("passport", listOf(
        ItemField("givenName", "Given names"),
        ItemField("surname", "Surname"),
        ItemField("dateOfBirth", "Date of birth"),
        ItemField("sex", "Sex"),
        ItemField("birthPlace", "Place of birth"),
        ItemField("nationality", "Nationality"),
        ItemField("passportNumber", "Passport number", ItemField.Style.SECRET),
        ItemField("passportType", "Type"),
        ItemField("nationalIdentificationNumber", "National ID number", ItemField.Style.SECRET),
        ItemField("issuingCountry", "Issuing country"),
        ItemField("issuingAuthority", "Issuing authority"),
        ItemField("issueDate", "Issued"),
        ItemField("expirationDate", "Expires"),
    ));

    val number: Int get() = ordinal + 1

    companion object {
        /** The kinds this app makes. The others are shown and can be edited when a server sends them. */
        val creatable = listOf(LOGIN, CARD, IDENTITY, SECURE_NOTE, BANK_ACCOUNT)

        internal fun of(number: Int?): ItemKind? = entries.firstOrNull { it.number == number }
    }
}

/** One line of an item: its name in the format and how to show it. */
data class ItemField(val id: String, val label: String, val style: Style = Style.TEXT) {
    /** NUMBER is shown masked, but without the password tools. */
    enum class Style(val isSecret: Boolean = false) {
        TEXT, USERNAME, EMAIL, PHONE, DIGITS, CODE, PASSWORD(true), SECRET(true), SECRET_DIGITS(true), NUMBER(true)
    }
}
