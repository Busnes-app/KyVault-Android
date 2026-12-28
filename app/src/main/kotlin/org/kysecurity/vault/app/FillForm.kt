package org.kysecurity.vault.app

import android.app.assist.AssistStructure
import android.service.autofill.FillContext
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import org.kysecurity.vault.tools.FormField
import org.kysecurity.vault.tools.FormFields
import org.kysecurity.vault.tools.FormFields.Role

/** The fields of a form that can be filled together, and where the form says it is from. */
class FillForm(val app: String, val scheme: String?, val host: String?, val fields: List<Pair<AutofillId, Role>>) {
    private class Node(
        val id: AutofillId, val field: FormField, val isWeb: Boolean, val isFocused: Boolean, val scheme: String?, val host: String?,
    ) {
        fun isWith(other: Node) = host == other.host && scheme == other.scheme && isWeb == other.isWeb
    }

    companion object {
        /** Null when the person is not in a field that belongs to a sign-in. [byHand]: they asked for it to be filled. */
        fun read(context: FillContext, byHand: Boolean): FillForm? {
            val structure = context.structure
            val all = ArrayList<Node>()
            for (index in 0 until structure.windowNodeCount) collect(structure.getWindowNodeAt(index).rootViewNode, null, null, all)
            // Web views do not mark the field; Android names it.
            val focused = all.firstOrNull { it.id == context.focusedId } ?: all.firstOrNull(Node::isFocused)
                // Android can ask as soon as a form appears. It does not ask again once the person goes to a field.
                ?: signIn(all) ?: return null
            // A page that does not say where it is from could be anybody's, whatever app it is in.
            if (focused.isWeb && focused.host == null) return null
            // One page can hold parts of others, and what is for one of them is never put into another.
            val form = all.filter(focused::isWith)
            val roles = FormFields.roles(form.map(Node::field)).toMutableList()
            val place = form.indexOf(focused)
            if (byHand && roles[place] == null) roles[place] = FormFields.roleAskedFor(focused.field)
            if (roles[place] == null) return null
            // Of several fields of one kind, the one the person is in, else the first.
            val chosen = Role.entries.mapNotNull { role ->
                val index = if (roles[place] == role) place else roles.indexOf(role)
                if (index < 0) null else form[index].id to role
            }
            return FillForm(structure.activityComponent.packageName, focused.scheme, focused.host, chosen)
        }

        private fun signIn(all: List<Node>): Node? {
            val roles = all.map { node -> all.filter(node::isWith).let { FormFields.roles(it.map(Node::field))[it.indexOf(node)] } }
            return (roles.indexOf(Role.PASSWORD).takeIf { it >= 0 } ?: roles.indexOfFirst { it != null }).let(all::getOrNull)
        }

        private fun collect(node: AssistStructure.ViewNode, scheme: String?, host: String?, into: MutableList<Node>) {
            if (node.visibility != View.VISIBLE) return
            val ownHost = node.webDomain?.takeIf(String::isNotEmpty)
            val nowScheme = if (ownHost != null) node.webScheme else scheme
            val nowHost = ownHost ?: host
            val id = node.autofillId
            if (id != null && node.isEnabled && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                into.add(Node(id, field(node), node.htmlInfo != null, node.isFocused, nowScheme, nowHost))
            }
            for (index in 0 until node.childCount) collect(node.getChildAt(index), nowScheme, nowHost, into)
        }

        private fun field(node: AssistStructure.ViewNode): FormField {
            val html = node.htmlInfo?.takeIf { it.tag.equals("input", ignoreCase = true) }?.attributes.orEmpty()
                .associate { it.first.orEmpty().lowercase() to it.second.orEmpty() }
            val isWeb = html.isNotEmpty()
            val variation = node.inputType and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION)
            return FormField(
                hints = node.autofillHints.orEmpty().toList() + html["autocomplete"].orEmpty().split(' ', '\t', '\n'),
                type = html["type"],
                names = listOfNotNull(node.idEntry, node.hint, node.contentDescription?.toString(), html["name"], html["id"], html["label"]),
                hidesText = !isWeb && variation in HIDDEN,
                takesEmail = !isWeb && variation in EMAIL,
            )
        }

        private const val TEXT = InputType.TYPE_CLASS_TEXT
        private val HIDDEN = setOf(
            TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
            InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD,
        )
        private val EMAIL = setOf(
            TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, TEXT or InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS,
        )
    }
}
