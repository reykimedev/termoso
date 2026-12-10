package dev.labdex.labterm.ui.web

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Dispatchers
import dev.labdex.labterm.core.WebCertItem
import android.net.http.SslCertificate
import dev.labdex.labterm.core.WebTabState
import dev.labdex.labterm.data.WebTabHandle
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.PromptDialog
import java.io.ByteArrayInputStream
import kotlinx.coroutines.launch

/**
 * A host's web UI in a Labterm tab: the page goes through the tab's own
 * proxy, so it reaches the host the way its SSH connection does (LAN, VPN
 * network, SSH) and nothing else. Links that leave the host open in the
 * system browser.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WebScreen(shell: ShellViewModel, tabId: String, onBack: () -> Unit) {
    val tabs by shell.web.tabs.collectAsStateWithLifecycle()
    val tab = tabs[tabId]
    if (tab == null) {
        LaunchedEffect(Unit) { onBack() }
        return
    }
    val scope = rememberCoroutineScope()
    val state by tab.state.collectAsStateWithLifecycle()
    val prompt by tab.prompt.collectAsStateWithLifecycle()
    val url by tab.url.collectAsStateWithLifecycle()
    val title by tab.title.collectAsStateWithLifecycle()
    val loading by tab.loading.collectAsStateWithLifecycle()
    val canGoBack by tab.canGoBack.collectAsStateWithLifecycle()
    val canGoForward by tab.canGoForward.collectAsStateWithLifecycle()
    val pageError by tab.pageError.collectAsStateWithLifecycle()
    val certRefused by tab.certRefused.collectAsStateWithLifecycle()
    var cert by remember { mutableStateOf<WebCertItem?>(null) }
    var reading by remember { mutableStateOf(false) }
    var proxied by remember(tabId) { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }

    val ready = state as? WebTabState.Ready
    LaunchedEffect(tabId, ready?.proxyPort) {
        val r = ready ?: return@LaunchedEffect
        runCatching { shell.web.show(tab, r.proxyPort.toInt()) }
            .onSuccess { proxied = true }
            .onFailure { tab.pageError.value = it.userMessage() }
    }

    BackHandler(enabled = canGoBack) { tab.view?.goBack() }
    cert?.let { c ->
        CertDialog(
            cert = c,
            source = stringResource(R.string.web_cert_source_ssh),
            onTrust = {
                val port = certRefused ?: return@CertDialog
                cert = null
                scope.launch {
                    runCatching { withContext(Dispatchers.IO) { tab.rust.trustCert(port.toUShort(), c.pin) } }
                        .onSuccess { tab.pageError.value = null; tab.certRefused.value = null; tab.view?.reload() }
                        .onFailure { shell.notify(it.userMessage()) }
                }
            },
            onDismiss = { cert = null },
        )
    }
    prompt?.let { p -> PromptDialog(p) { answer -> scope.launch { tab.answer(p, answer) } } }

    fun close() {
        scope.launch { shell.web.close(tab.id) }
        onBack()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                title = {
                    Column {
                        Text(title.ifBlank { tab.link.label }, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            listOfNotNull(url, ready?.via?.let { str(R.string.web_via, it) }).joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                actions = {
                    if (url.startsWith("https://")) {
                        Icon(
                            Icons.Filled.Lock,
                            contentDescription = stringResource(R.string.web_secure),
                            modifier = Modifier.padding(end = 4.dp),
                        )
                    }
                    IconButton(onClick = { tab.view?.reload() }, enabled = proxied) {
                        Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.web_reload))
                    }
                    IconButton(onClick = { menu = true }) {
                        Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.more))
                    }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.web_back)) },
                            leadingIcon = { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) },
                            enabled = canGoBack,
                            onClick = { menu = false; tab.view?.goBack() },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.web_forward)) },
                            leadingIcon = { Icon(Icons.AutoMirrored.Filled.ArrowForward, null) },
                            enabled = canGoForward,
                            onClick = { menu = false; tab.view?.goForward() },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.web_home)) },
                            leadingIcon = { Icon(Icons.Filled.Home, null) },
                            enabled = ready != null,
                            onClick = { menu = false; ready?.let { tab.view?.loadUrl(it.url) } },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.web_close_tab)) },
                            leadingIcon = { Icon(Icons.Filled.Close, null) },
                            onClick = { menu = false; close() },
                        )
                    }
                },
            )
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            when (val s = state) {
                is WebTabState.Connecting -> Centered {
                    CircularProgressIndicator()
                    Text(s.detail, style = MaterialTheme.typography.bodyMedium)
                }
                is WebTabState.Failed -> Centered {
                    Icon(Icons.Filled.Warning, null, tint = MaterialTheme.colorScheme.error)
                    Text(stringResource(R.string.web_open_failed), style = MaterialTheme.typography.titleMedium)
                    Text(s.message, style = MaterialTheme.typography.bodyMedium)
                    OutlinedButton(onClick = ::close) { Text(stringResource(R.string.web_close_tab)) }
                }
                is WebTabState.Closed -> Centered { Text(stringResource(R.string.web_tab_closed)) }
                is WebTabState.Ready -> if (proxied) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            val created = tab.view == null
                            tab.webView(ctx) { wrapped -> newWebView(wrapped, tab) }.also { v ->
                                (v.parent as? ViewGroup)?.removeView(v)
                                v.onResume()
                                if (created) v.loadUrl(s.url)
                            }
                        },
                        onRelease = { v -> v.onPause() },
                    )
                    if (loading) LinearProgressIndicator(Modifier.fillMaxWidth().align(Alignment.TopCenter))
                    pageError?.let { err ->
                        Centered {
                            Icon(Icons.Filled.Warning, null, tint = MaterialTheme.colorScheme.error)
                            Text(err, style = MaterialTheme.typography.bodyMedium)
                            val port = certRefused
                            if (port != null) {
                                Button(
                                    enabled = !reading,
                                    onClick = {
                                        reading = true
                                        scope.launch {
                                            runCatching { withContext(Dispatchers.IO) { tab.rust.readCert(port.toUShort()) } }
                                                .onSuccess { cert = it }
                                                .onFailure { shell.notify(it.userMessage()) }
                                            reading = false
                                        }
                                    },
                                ) { Text(stringResource(if (reading) R.string.web_cert_reading else R.string.web_cert_read_over_ssh)) }
                            }
                            OutlinedButton(onClick = { tab.pageError.value = null; tab.view?.reload() }) {
                                Text(stringResource(R.string.try_again))
                            }
                        }
                    }
                } else {
                    pageError?.let { err -> Centered { Text(err) } } ?: Centered { CircularProgressIndicator() }
                }
            }
        }
    }
}

/** The DER bytes of a WebView certificate (no API before 29 hands them out directly). */
private fun certDer(cert: SslCertificate?): ByteArray? =
    cert?.let { SslCertificate.saveState(it).getByteArray("x509-certificate") }

@Composable
private fun Centered(content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) { content() }
}

/** Opens [url] outside the tab, in the system browser. */
private fun openOutside(context: Context, url: String) {
    runCatching {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

/** The tab's proxy, as WebView names the challenger (no port given). */
private const val PROXY_HOST = "127.0.0.1"

/** Schemes a page may use for its own content without a network request. */
private val LOCAL_SCHEMES = setOf("data", "blob", "about")

@SuppressLint("SetJavaScriptEnabled")
private fun newWebView(context: Context, tab: WebTabHandle): WebView = WebView(context).apply {
    layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    settings.apply {
        javaScriptEnabled = true
        domStorageEnabled = true
        // A new window would escape the checks below; links load in place.
        setSupportMultipleWindows(false)
        javaScriptCanOpenWindowsAutomatically = false
        allowFileAccess = false
        allowContentAccess = false
        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        setGeolocationEnabled(false)
        builtInZoomControls = true
        displayZoomControls = false
        useWideViewPort = true
        loadWithOverviewMode = true
    }
    CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
    setDownloadListener { _, _, _, _, _ -> tab.pageError.value = str(R.string.web_no_downloads) }
    webViewClient = object : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val target = request.url.toString()
            if (tab.rust.allows(target)) return false
            if (request.isForMainFrame && request.hasGesture()) openOutside(view.context, target)
            return true
        }

        // Out-of-scope requests (a CDN script, a tracker) never leave the
        // device: the proxy would refuse them too, this saves the round trip.
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
            val target = request.url
            if (target.scheme in LOCAL_SCHEMES || tab.rust.allows(target.toString())) return null
            return WebResourceResponse("text/plain", "utf-8", 403, "Forbidden", emptyMap(), ByteArrayInputStream(ByteArray(0)))
        }

        override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
            tab.url.value = url
            tab.loading.value = true
            tab.pageError.value = null
            tab.certRefused.value = null
        }

        override fun onPageFinished(view: WebView, url: String) {
            tab.url.value = url
            tab.loading.value = false
            tab.canGoBack.value = view.canGoBack()
            tab.canGoForward.value = view.canGoForward()
        }

        override fun doUpdateVisitedHistory(view: WebView, url: String, isReload: Boolean) {
            tab.url.value = url
            tab.canGoBack.value = view.canGoBack()
            tab.canGoForward.value = view.canGoForward()
        }

        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
            if (request.isForMainFrame) tab.pageError.value = error.description?.toString() ?: str(R.string.web_open_failed)
        }

        // The tab's proxy asks for its own password (other apps can reach
        // its loopback port too). Answer only its challenge: its address and
        // random realm; a page's own 401 is cancelled as before.
        override fun onReceivedHttpAuthRequest(view: WebView, handler: HttpAuthHandler, host: String, realm: String) {
            val r = tab.state.value as? WebTabState.Ready
            if (r != null && realm == r.proxyRealm && host == PROXY_HOST) {
                handler.proceed(r.proxyUser, r.proxyPassword)
                return
            }
            handler.cancel()
        }

        // No "proceed anyway": a certificate the device does not trust is
        // refused unless the link pins its key (read over SSH or pasted).
        override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
            val der = certDer(error.certificate)
            if (der != null && runCatching { tab.rust.trustsCert(error.url, der) }.getOrDefault(false)) {
                handler.proceed()
                return
            }
            handler.cancel()
            tab.certRefused.value = runCatching { Uri.parse(error.url).port }.getOrDefault(-1).let { if (it > 0) it else 443 }
            tab.pageError.value = str(R.string.web_cert_untrusted_pin)
        }
    }
    webChromeClient = object : WebChromeClient() {
        override fun onReceivedTitle(view: WebView, title: String?) {
            if (!title.isNullOrBlank()) tab.title.value = title
        }
    }
}
