package cy.hexor.tsunagi

import android.view.View
import android.view.inputmethod.EditorInfo
import android.text.InputType
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

class DraftInputTest {
    @Test fun keyboardCanReadAndReplaceSpacesAndComposingWordsAtTheCursor() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        instrumentation.runOnMainSync {
            val view = View(instrumentation.targetContext)
            val info = EditorInfo()
            val edits = mutableListOf<DraftText>()
            val input = DraftInput(view, info, DraftText("🐶 Привет мир", 9, 9), 32768, { edits.add(it) }, {})
            check(info.inputType and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS == 0)
            check(info.initialSelStart == 10 && info.initialSelEnd == 10)
            check(input.getTextBeforeCursor(20, 0).toString() == "🐶 Привет ")
            check(input.getTextAfterCursor(20, 0).toString() == "мир")
            input.beginBatchEdit()
            input.deleteSurroundingText(1, 0)
            input.commitText(". ", 1)
            input.endBatchEdit()
            check(edits.single() == DraftText("🐶 Привет. мир", 10, 10))
            input.setSelection(11, 14)
            input.setComposingText("с", 1)
            input.setComposingText("сн", 1)
            input.commitText("снова", 1)
            check(edits.last() == DraftText("🐶 Привет. снова", 15, 15))
            check(input.performContextMenuAction(android.R.id.selectAll))
            val extracted = input.getExtractedText(android.view.inputmethod.ExtractedTextRequest(), 0)
            check(extracted.text.toString() == "🐶 Привет. снова")
            check(extracted.selectionStart == 0 && extracted.selectionEnd == extracted.text.length)
            input.closeConnection()
            val count = edits.size
            input.commitText("late", 1)
            check(edits.size == count)
        }
    }
}
