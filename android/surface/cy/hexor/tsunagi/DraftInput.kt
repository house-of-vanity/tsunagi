package cy.hexor.tsunagi

import android.text.InputFilter
import android.text.InputType
import android.text.Selection
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.ExtractedText
import android.view.inputmethod.ExtractedTextRequest
import android.view.inputmethod.InputMethodManager

/** egui selection offsets count Unicode code points. Android selections count UTF-16 units. */
internal data class DraftText(val text: String, val anchor: Int, val caret: Int)

/** Give the keyboard a standard editable for composing, cursor queries and replacements. */
internal class DraftInput(
    private val view: View,
    info: EditorInfo,
    initial: DraftText,
    limit: Int,
    private val changed: (DraftText) -> Unit,
    private val submit: () -> Unit
) : BaseInputConnection(view, true) {
    private val buffer = requireNotNull(getEditable())
    private var last = initial
    private var batches = 0
    private var closed = false

    init {
        buffer.append(initial.text)
        buffer.filters = arrayOf(InputFilter.LengthFilter(limit))
        val length = initial.text.codePointCount(0, initial.text.length)
        val start = initial.text.offsetByCodePoints(0, initial.anchor.coerceIn(0, length))
        val end = initial.text.offsetByCodePoints(0, initial.caret.coerceIn(0, length))
        Selection.setSelection(buffer, start, end)
        info.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_AUTO_CORRECT or
            InputType.TYPE_TEXT_FLAG_CAP_SENTENCES or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        info.imeOptions = EditorInfo.IME_ACTION_SEND or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        info.initialSelStart = start
        info.initialSelEnd = end
        if (android.os.Build.VERSION.SDK_INT >= 30) info.setInitialSurroundingText(buffer)
    }

    private fun publish() {
        if (closed || batches > 0) return
        val start = Selection.getSelectionStart(buffer)
        val end = Selection.getSelectionEnd(buffer)
        if (start < 0 || end < 0) return
        val text = buffer.toString()
        val draft = DraftText(text, text.codePointCount(0, start), text.codePointCount(0, end))
        if (draft != last) {
            last = draft
            changed(draft)
        }
        view.context.getSystemService(InputMethodManager::class.java).updateSelection(
            view, start, end, getComposingSpanStart(buffer), getComposingSpanEnd(buffer)
        )
    }

    override fun beginBatchEdit(): Boolean { batches++; return true }
    override fun endBatchEdit(): Boolean {
        if (batches > 0) batches--
        publish()
        return batches > 0
    }
    override fun setSelection(start: Int, end: Int): Boolean =
        super.setSelection(start, end).also { publish() }

    override fun getExtractedText(request: ExtractedTextRequest?, flags: Int) = ExtractedText().apply {
        text = buffer.toString()
        selectionStart = Selection.getSelectionStart(buffer)
        selectionEnd = Selection.getSelectionEnd(buffer)
        partialStartOffset = -1
        partialEndOffset = -1
    }

    override fun performContextMenuAction(id: Int): Boolean {
        if (closed) return false
        val clipboard = view.context.getSystemService(android.content.ClipboardManager::class.java)
        return when (id) {
            android.R.id.selectAll -> setSelection(0, buffer.length)
            android.R.id.copy, android.R.id.cut -> {
                val selection = getSelectedText(0) ?: return false
                clipboard.setPrimaryClip(android.content.ClipData.newPlainText(null, selection))
                if (id == android.R.id.cut) commitText("", 1) else true
            }
            android.R.id.paste, android.R.id.pasteAsPlainText -> {
                val clip = clipboard.primaryClip ?: return false
                val text = clip.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text ?: return false
                commitText(text.toString(), 1)
            }
            else -> super.performContextMenuAction(id)
        }
    }

    override fun performEditorAction(action: Int): Boolean {
        if (closed) return false
        finishComposingText()
        submit()
        return true
    }

    override fun sendKeyEvent(event: KeyEvent): Boolean = !closed && view.dispatchKeyEvent(event)

    override fun closeConnection() {
        closed = true
        super.closeConnection()
    }
}
