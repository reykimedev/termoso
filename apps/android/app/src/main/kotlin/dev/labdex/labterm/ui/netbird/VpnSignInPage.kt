package dev.labdex.labterm.ui.netbird

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.net.Uri
import android.view.ViewGroup
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import dev.labdex.labterm.R
import dev.labdex.labterm.data.WebManager
import java.io.ByteArrayInputStream

/**
 * Where VPN sign-in pages open. By default in a private web view of the app's own: a WebView
 * profile used for nothing else (not Chrome's cookies, not NetBird's own app, not web link
 * tabs), wiped before and after each sign-in. Its redirect back to the app is handed to the
 * sign-in before it loads, so nothing listens on localhost and no other app on the phone can
 * reach the sign-in or find its port taken.
 */
internal object VpnSignInBrowser {
    private const val PROFILE = "labterm-vpn-sign-in"

    /**
     * Whether the private web view can be used: the WebView must have profiles, and no web link
     * tab may be open (their proxy setting covers every WebView of the app and only lets the
     * tab's host through).
     */
    fun inAppSupported(): Boolean =
        WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE) && !WebManager.proxyActive

    /** Drop everything the sign-in profile kept (cookies, site storage). Main thread. */
    @SuppressLint("RequiresFeature") // only after inAppSupported()
    fun wipe() {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) return
        runCatching {
            val p = ProfileStore.getInstance().getOrCreateProfile(PROFILE)
            p.cookieManager.removeAllCookies(null)
            p.cookieManager.flush()
            p.webStorage.deleteAllData()
        }
    }

    @SuppressLint("RequiresFeature", "SetJavaScriptEnabled")
    fun newWebView(context: Context, onRedirect: (String) -> Boolean): WebView = WebView(context).apply {
        // Before anything else touches the view: it then never sees the app's default cookies.
        WebViewCompat.setProfile(this, PROFILE)
        layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            setSupportMultipleWindows(false)
            javaScriptCanOpenWindowsAutomatically = false
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setGeolocationEnabled(false)
        }
        setDownloadListener { _, _, _, _, _ -> }
        webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val target = request.url
                if (onRedirect(target.toString())) return true
                // Web pages only: no intent:, market: or app links out of the sign-in.
                return target.scheme != "https" && target.scheme != "http"
            }

            // Nothing in the sign-in page reaches this phone's loopback: the redirect is
            // handed over here too (a POST answered with a redirect skips the method above),
            // and any other localhost request gets an empty answer.
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                if (!isLoopback(request.url)) return null
                if (request.isForMainFrame) onRedirect(request.url.toString())
                return WebResourceResponse("text/plain", "utf-8", 204, "No Content", emptyMap(), ByteArrayInputStream(ByteArray(0)))
            }
        }
    }

    private fun isLoopback(u: Uri): Boolean =
        u.host?.trim('[', ']')?.lowercase() in setOf("localhost", "127.0.0.1", "::1")

    /**
     * Open [url] in a browser outside the app (the user chose it, or the private web view is
     * not available). A Custom Tab asked to be ephemeral: browsers that support it (Chrome
     * 136 and later) keep its cookies apart and drop them when it closes; others ignore the
     * request and share their sign-ins. False when no browser exists.
     */
    fun openOutside(context: Context, url: String): Boolean =
        try {
            val tab = CustomTabsIntent.Builder().setShowTitle(true).build()
            tab.intent.putExtra(EXTRA_EPHEMERAL, true)
            tab.launchUrl(context, Uri.parse(url))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }

    // CustomTabsIntent.EXTRA_ENABLE_EPHEMERAL_BROWSING, set directly so it does not depend
    // on the experimental builder API.
    private const val EXTRA_EPHEMERAL = "androidx.browser.customtabs.extra.ENABLE_EPHEMERAL_BROWSING"
}

/**
 * The sign-in page in the app's private web view, full screen over the sign-in dialog.
 * [onRedirect] gets every URL the page is about to load and returns true for the sign-in's
 * redirect. [onUseBrowser] moves the sign-in to a browser (passkeys, providers that refuse
 * in-app pages); [onClose] cancels it.
 */
@Composable
internal fun VpnSignInPage(
    title: String,
    url: String,
    onRedirect: (String) -> Boolean,
    onUseBrowser: () -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val view = remember(url) {
        VpnSignInBrowser.wipe()
        VpnSignInBrowser.newWebView(context, onRedirect).also { it.loadUrl(url) }
    }
    DisposableEffect(view) {
        onDispose {
            view.stopLoading()
            (view.parent as? ViewGroup)?.removeView(view)
            view.destroy()
            VpnSignInBrowser.wipe()
        }
    }
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize()) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onClose) { Icon(Icons.Default.Close, stringResource(R.string.cancel)) }
                    Text(
                        title,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onUseBrowser) { Text(stringResource(R.string.netbird_use_browser)) }
                }
                AndroidView(factory = { view }, modifier = Modifier.fillMaxSize())
            }
        }
    }
}
