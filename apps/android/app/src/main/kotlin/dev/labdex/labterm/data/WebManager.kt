package dev.labdex.labterm.data

import android.annotation.SuppressLint
import android.content.Context
import android.content.MutableContextWrapper
import android.webkit.CookieManager
import android.webkit.WebStorage
import android.webkit.WebView
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ConnectStage
import dev.labdex.labterm.core.PromptAnswer
import dev.labdex.labterm.core.PromptRequest
import dev.labdex.labterm.core.WebLinkItem
import dev.labdex.labterm.core.WebTab
import dev.labdex.labterm.core.WebTabListener
import dev.labdex.labterm.core.WebTabState
import dev.labdex.labterm.str
import java.util.UUID
import kotlin.coroutines.resume
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/** Rust web tab callbacks republished as flows for the UI. */
class WebBridge : WebTabListener {
    private val _state = MutableStateFlow<WebTabState>(
        WebTabState.Connecting(str(R.string.connecting_ellipsis), ConnectStage.Connecting, null),
    )
    val state: StateFlow<WebTabState> = _state.asStateFlow()

    private val _prompt = MutableStateFlow<PendingPrompt?>(null)
    val prompt: StateFlow<PendingPrompt?> = _prompt.asStateFlow()

    override fun onState(state: WebTabState) {
        _state.value = state
        if (state !is WebTabState.Connecting) _prompt.value = null
    }

    override fun onPrompt(promptId: ULong, request: PromptRequest) {
        _prompt.value = PendingPrompt(promptId, request)
    }

    fun promptAnswered(id: ULong) {
        _prompt.update { if (it?.id == id) null else it }
    }
}

/**
 * One open web link of a host. The page ([view]) lives here, not in the
 * screen, so leaving the tab and coming back keeps it as it was.
 */
class WebTabHandle(
    val id: String,
    val hostId: String,
    val hostLabel: String,
    val link: WebLinkItem,
    val rust: WebTab,
    private val bridge: WebBridge,
) {
    val state: StateFlow<WebTabState> get() = bridge.state
    val prompt: StateFlow<PendingPrompt?> get() = bridge.prompt

    /** What the address bar shows. */
    val url = MutableStateFlow(link.url)
    val title = MutableStateFlow(link.label)
    val loading = MutableStateFlow(false)
    val canGoBack = MutableStateFlow(false)
    val canGoForward = MutableStateFlow(false)
    /** Why the page could not load (certificate, network), until the next load. */
    val pageError = MutableStateFlow<String?>(null)
    /** The port whose certificate the device refused and no pin names, until the next load. */
    val certRefused = MutableStateFlow<Int?>(null)

    internal var context: MutableContextWrapper? = null
    internal var view: WebView? = null

    /** The tab's web view, created on first use; [activity] becomes its context. */
    fun webView(activity: Context, create: (Context) -> WebView): WebView {
        context?.baseContext = activity
        view?.let { return it }
        val wrapper = MutableContextWrapper(activity)
        context = wrapper
        return create(wrapper).also { view = it }
    }

    suspend fun answer(prompt: PendingPrompt, answer: PromptAnswer): Boolean {
        bridge.promptAnswered(prompt.id)
        return withContext(Dispatchers.IO) { rust.answer(prompt.id, answer) }
    }
}

/**
 * Open web tabs of one unlocked vault. Every page goes through its tab's
 * loopback proxy (Rust `webproxy`); Android has one proxy setting for the
 * whole app, so it follows the tab on screen ([show]). A page of a tab in
 * the background then reaches the wrong proxy, which refuses it: it can
 * never go anywhere its own host's proxy would not let it.
 *
 * Cookies and site storage live only while a tab is open: closing the last
 * one clears them.
 */
class WebManager(private val repo: VaultRepository) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val watchers = mutableMapOf<String, Job>()

    private val _tabs = MutableStateFlow<Map<String, WebTabHandle>>(emptyMap())
    val tabs: StateFlow<Map<String, WebTabHandle>> = _tabs.asStateFlow()

    private var proxyPort: Int?
        get() = activePort
        set(v) {
            activePort = v
        }

    companion object {
        @Volatile private var activePort: Int? = null

        /** Whether the app's WebViews go through a web tab's proxy right now. */
        val proxyActive: Boolean get() = activePort != null
    }

    fun find(id: String): WebTabHandle? = _tabs.value[id]

    /** Open [link] of a host, or return the tab that already shows it. */
    suspend fun open(hostId: String, vaultId: String?, hostLabel: String, link: WebLinkItem): WebTabHandle {
        _tabs.value.values.firstOrNull {
            it.hostId == hostId && it.link.scheme == link.scheme && it.link.port == link.port
        }?.let { return it }
        val bridge = WebBridge()
        val rust = repo.read { webOpen(hostId, vaultId, link.scheme, link.port, bridge) }
        val tab = WebTabHandle(UUID.randomUUID().toString(), hostId, hostLabel, link, rust, bridge)
        _tabs.update { it + (tab.id to tab) }
        watchers[tab.id] = scope.launch {
            tab.state.collect { s -> if (s is WebTabState.Closed) close(tab.id) }
        }
        return tab
    }

    /** Open web link item [itemId] (its routes tried in order), or return its open tab. */
    suspend fun openItem(itemId: String): WebTabHandle {
        val key = "item:$itemId"
        _tabs.value.values.firstOrNull { it.hostId == key }?.let { return it }
        val item = repo.read { webItems(null) }.firstOrNull { it.id == itemId }
            ?: throw IllegalStateException(str(R.string.web_item_gone))
        val bridge = WebBridge()
        val rust = repo.read { webOpenItem(itemId, bridge) }
        // The tab shows the item's name and address until the page has its own.
        val link = WebLinkItem(item.label, "", 0u, "", false, false, item.url, item.certPins)
        val tab = WebTabHandle(UUID.randomUUID().toString(), key, item.label, link, rust, bridge)
        _tabs.update { it + (tab.id to tab) }
        watchers[tab.id] = scope.launch {
            tab.state.collect { s -> if (s is WebTabState.Closed) close(tab.id) }
        }
        return tab
    }

    /**
     * Send the app's web traffic to [tab]'s proxy. Waits until Android has
     * applied it, so the first page load cannot slip past it.
     */
    @SuppressLint("RequiresFeature") // checked first: older WebViews get a clear error
    suspend fun show(tab: WebTabHandle, port: Int) {
        if (proxyPort == port) return
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            throw IllegalStateException(str(R.string.web_tab_unsupported))
        }
        val config = ProxyConfig.Builder()
            .addProxyRule("127.0.0.1:$port")
            // Android adds loopback to the bypass list by default; nothing
            // a tab loads may go around the proxy.
            .removeImplicitRules()
            .build()
        suspendCancellableCoroutine { cont ->
            ProxyController.getInstance().setProxyOverride(config, { it.run() }) { cont.resume(Unit) }
        }
        proxyPort = port
        tab.pageError.value = null
    }

    suspend fun close(id: String) {
        val tab = _tabs.value[id] ?: return
        watchers.remove(id)?.cancel()
        _tabs.update { it - id }
        withContext(Dispatchers.Main) {
            tab.view?.let { v ->
                (v.parent as? android.view.ViewGroup)?.removeView(v)
                v.stopLoading()
                v.destroy()
            }
            tab.view = null
            tab.context = null
        }
        withContext(Dispatchers.IO) { runCatching { tab.rust.stop() } }
        if (_tabs.value.isEmpty()) forgetSites()
    }

    suspend fun closeAll() {
        _tabs.value.keys.toList().forEach { close(it) }
    }

    /** No tab left: drop the proxy setting, cookies and site storage. */
    @SuppressLint("RequiresFeature") // checked in the condition
    private suspend fun forgetSites() = withContext(Dispatchers.Main) {
        if (proxyPort != null && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            suspendCancellableCoroutine { cont ->
                ProxyController.getInstance().clearProxyOverride({ it.run() }) { cont.resume(Unit) }
            }
        }
        proxyPort = null
        CookieManager.getInstance().removeAllCookies(null)
        CookieManager.getInstance().flush()
        WebStorage.getInstance().deleteAllData()
    }
}
