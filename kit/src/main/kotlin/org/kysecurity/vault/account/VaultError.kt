package org.kysecurity.vault.account

enum class SecondFactor(internal val number: Int) { AUTHENTICATOR(0), EMAIL(1), YUBI_KEY(3) }

/** What can go wrong, in words a person can act on. */
sealed class VaultError(text: String) : Exception(text, null, false, false) {
    open val text: String get() = message.orEmpty()

    data object Unreachable : VaultError("Could not reach the server. Check your connection and try again.")
    data object Busy : VaultError("The server is busy. Try again in a moment.")
    data object NotAVault : VaultError("There is no vault server at this address. Check the address and try again.")

    /** The server's own words. They are for the person's eyes: who can say what a server puts into them, so no log gets them. */
    data class Refused(val words: String) : VaultError("Refused.") {
        override val text: String get() = words
        override fun toString() = "Refused"
    }

    /** The server wants a code. Empty: only ways this app does not have. */
    data class NeedsCode(val ways: List<SecondFactor>) : VaultError(
        if (ways.isEmpty()) "This account uses a second step this app can't do yet. Add an authenticator app or email code in the web vault."
        else "Enter your verification code."
    )
    data object SignInAgain : VaultError("Your sign-in has ended. Sign in again to sync. Your vault stays on this phone.")

    /** Two answers agree that this phone or its person was removed. The vault stays here all the same. */
    data object DeviceRemoved : VaultError(
        "This phone was removed from the account. It can't sync any more. The copy of your vault stays here until you sign out."
    )
    data object WeakKDF : VaultError(
        "This account protects its master password with settings this app does not accept. Raise them in the web vault under Settings, Security, Keys, then try again."
    )

    /** The server asks for less than at the sign-in before. */
    data object WeakerKDF : VaultError(
        "The server now protects your master password with other, weaker settings than before, so nothing was sent to it. If you changed them yourself, sign out here and sign in again."
    )
    data object ChangedElsewhere : VaultError(
        "This item was changed somewhere else, so your changes were not saved. Close it, look at the new version and edit that."
    )
    data object NoKeyring : VaultError("Open your vault in a browser once to set it up, then sign in here again.")
    data object OtherAccount : VaultError("The server answered for another account. Sign out and sign in again.")

    /** The server's vault is encrypted with another key than this phone holds. */
    data object OtherKey : VaultError(
        "The vault on the server is encrypted with another key, so the copy on this phone was left as it was. Sign in again to get the new key."
    )
    /** Another person's vault, or one whose key can't say whose it is, lies on this phone without a sign-in. */
    data object KeptVault : VaultError(
        "This phone still holds a vault that can't be opened with this account. Sign in with the account it belongs to, or sign out here first. That erases it from this phone."
    )
    data object Unfinished : VaultError("Sign-in didn't finish. Try again.")
    data object WrongFilePassword : VaultError("That password did not open this file.")
    data object NoScreenLock : VaultError("Set a screen lock for this phone in Settings first. It protects your vault.")
    data object Cancelled : VaultError("Cancelled.")
    data object Storage : VaultError("The vault could not be saved on this phone. Check the free space and try again.")
    data object KeyStorage : VaultError(
        "This phone's key storage did not answer. Try again, or restart the phone. Nothing was erased."
    )
}
