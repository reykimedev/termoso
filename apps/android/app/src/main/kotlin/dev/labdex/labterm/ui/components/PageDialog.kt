package dev.labdex.labterm.ui.components

import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import dev.labdex.labterm.R

/**
 * A full-screen page over the current screen (editors, the OpenID providers list, the debug log).
 *
 * A plain [Dialog] fades in like an alert, which reads wrong for a page. This one slides in from
 * the side and back out on close, matching the screens the navigation pushes, and drops the dim
 * so the page behind stays visible while it moves.
 */
@Composable
fun PageDialog(onDismissRequest: () -> Unit, content: @Composable () -> Unit) {
    Dialog(onDismissRequest = onDismissRequest, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        val view = LocalView.current
        val window = ((view as? DialogWindowProvider) ?: (view.parent as? DialogWindowProvider))?.window
        // Runs in the first composition, before the window's first frame, so the enter animation uses it too.
        SideEffect {
            if (window != null && window.attributes.windowAnimations != R.style.Animation_Labterm_Page) {
                window.setWindowAnimations(R.style.Animation_Labterm_Page)
                window.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            }
        }
        content()
    }
}
