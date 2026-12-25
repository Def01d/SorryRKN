package dev.graybridge;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import android.service.quicksettings.TileService;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.*;
import org.json.*;

/** Device-wide Xray / Naive / Mirage route via an authenticated, loopback-only SOCKS listener. */
public class RemoteVpnService extends VpnService {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private java.lang.Process engine;
    private java.lang.Process transportEngine;
    private Thread tunnel;
    private ParcelFileDescriptor fd;
    private File yaml;
    private boolean active;
    private volatile boolean stopping;
    private int reconnectAttempts;
    private long connectedSinceElapsed;
    private NaiveEngine naive;
    private MirageEngine mirage;
    private ConnectivityManager.NetworkCallback netCallback;
    private Network lastUnderlyingNetwork;
    private Runnable pendingNetworkHandoff;

    static String status(Context c) { return Settings.prefs(c).getString("remote_state", "off"); }
    static boolean busy(Context c) { return java.util.Arrays.asList("starting", "on", "stopping").contains(status(c)); }
    static void state(Context c, String value, String error) {
        Settings.prefs(c).edit().putString("remote_state", value).putString("remote_error", error).apply();
        TileService.requestListeningState(c, new ComponentName(c, BridgeTile.class));
    }
    static boolean canStart(Context c) {
        try {
            if (Settings.prefs(c).getString("remote_mode", "server").equals("server")) {
                JSONObject srv = RemoteVault.read(c, "server");
                return !srv.optString("active_uri", "").isEmpty() || srv.has("https");
            }
            JSONObject book = RemoteSubscriptions.library(c);
            return book.getJSONArray("groups").length() > 0 && RemoteSubscriptions.selected(book) != null;
        } catch (Exception e) { return false; }
    }
    static void start(Context c) {
        Settings.prefs(c).edit().putBoolean("remote_desired", true).apply();
        state(c, "starting", "");
        c.startForegroundService(new Intent(c, RemoteVpnService.class));
    }
    static void stop(Context c) {
        Settings.prefs(c).edit().putBoolean("remote_desired", false).apply();
        state(c, "stopping", "");
        c.startService(new Intent(c, RemoteVpnService.class).setAction("stop"));
    }
    static void restart(Context c) {
        c.startService(new Intent(c, RemoteVpnService.class).setAction("restart"));
    }

    private void foreground(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("remote", "VPN", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 5, new Intent(this, RemoteActivity.class),
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent close = PendingIntent.getService(this, 8, new Intent(this, RemoteVpnService.class).setAction("stop"),
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, "remote").setSmallIcon(R.drawable.ic_bridge)
            .setContentTitle("SorryRKN · VPN").setContentText(text).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true)
            .addAction(new Notification.Action.Builder(null, "Отключить", close).build()).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(213, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(213, n);
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        if ("stop".equals(action)) {
            stopping = true;
            Settings.prefs(this).edit().putBoolean("remote_desired", false).apply();
            foreground("Отключение…");
            worker.execute(() -> finish(id, ""));
            return START_NOT_STICKY;
        }
        if (intent == null) {
            boolean desired = Settings.prefs(this).getBoolean("remote_desired", false);
            if (!desired || VpnService.prepare(this) != null || !canStart(this)) {
                stopping = true;
                foreground("Отключение…");
                worker.execute(() -> finish(id, ""));
                return START_NOT_STICKY;
            }
        }
        stopping = false;
        if ("restart".equals(action)) {
            foreground("Применяем настройки…");
            state(this, "starting", "");
            worker.execute(() -> {
                reconnectAttempts = 0;
                close();
                launchEngine(id);
            });
            return START_STICKY;
        }
        foreground("Подключение…");
        worker.execute(() -> {
            if (active) return;
            reconnectAttempts = 0;
            launchEngine(id);
        });
        return START_STICKY;
    }

    private void registerNetworkWatcher() {
        if (netCallback != null) return;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return;
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    return;
                }
                try { setUnderlyingNetworks(new Network[]{network}); } catch (Exception ignored) { }
                Network prev = lastUnderlyingNetwork;
                lastUnderlyingNetwork = network;
                if (prev != null && !prev.equals(network) && !stopping) {
                    scheduleNetworkHandoff();
                }
            }
            @Override public void onLost(Network network) {
                if (network.equals(lastUnderlyingNetwork)) {
                    try { setUnderlyingNetworks(null); } catch (Exception ignored) { }
                }
            }
        };
        try {
            cm.registerDefaultNetworkCallback(cb);
            netCallback = cb;
        } catch (Exception ignored) { }
    }

    private void unregisterNetworkWatcher() {
        if (pendingNetworkHandoff != null) {
            mainHandler.removeCallbacks(pendingNetworkHandoff);
            pendingNetworkHandoff = null;
        }
        if (netCallback != null) {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm != null) {
                try { cm.unregisterNetworkCallback(netCallback); } catch (Exception ignored) { }
            }
            netCallback = null;
        }
        lastUnderlyingNetwork = null;
    }

    private void scheduleNetworkHandoff() {
        if (pendingNetworkHandoff != null) {
            mainHandler.removeCallbacks(pendingNetworkHandoff);
        }
        pendingNetworkHandoff = () -> {
            pendingNetworkHandoff = null;
            if (stopping || !Settings.prefs(this).getBoolean("remote_desired", false)) return;
            try {
                worker.execute(() -> {
                    if (!active || stopping) return;
                    foreground("Переключение сети…");
                    reconnectAttempts = 0;
                    close();
                    launchEngine(0);
                });
            } catch (RejectedExecutionException ignored) { }
        };
        mainHandler.postDelayed(pendingNetworkHandoff, 900);
    }

    private void handleUnexpectedDrop(int id, String reason) {
        if (stopping || !Settings.prefs(this).getBoolean("remote_desired", false)) {
            finish(id, "");
            return;
        }
        if (connectedSinceElapsed > 0 && SystemClock.elapsedRealtime() - connectedSinceElapsed > 30_000L) {
            reconnectAttempts = 0;
        }
        if (reconnectAttempts < 3 && VpnService.prepare(this) == null && canStart(this)) {
            int attempt = ++reconnectAttempts;
            long delayMs = attempt == 1 ? 1500L : (attempt == 2 ? 3000L : 6000L);
            foreground("Восстановление связи (" + attempt + "/3)…");
            close();
            try { Thread.sleep(delayMs); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
            if (stopping || !Settings.prefs(this).getBoolean("remote_desired", false)) {
                finish(id, "");
                return;
            }
            launchEngine(id);
            return;
        }
        Settings.prefs(this).edit().putBoolean("remote_desired", false).apply();
        finish(id, reason);
    }

    private void launchEngine(int id) {
        try {
            startEngine();
            active = true;
            connectedSinceElapsed = SystemClock.elapsedRealtime();
            registerNetworkWatcher();
            state(this, "on", "");
            foreground("Защищённое подключение");
            java.lang.Process child = engine;
            new Thread(() -> {
                try {
                    child.waitFor();
                    worker.execute(() -> {
                        if (engine == child) handleUnexpectedDrop(id, "Соединение завершилось");
                    });
                } catch (InterruptedException | RejectedExecutionException ignored) { }
            }, "xray-exit").start();
            java.lang.Process auxChild = transportEngine;
            if (auxChild != null) new Thread(() -> {
                try {
                    auxChild.waitFor();
                    worker.execute(() -> {
                        if (transportEngine == auxChild) handleUnexpectedDrop(id, "Транспортное соединение завершилось");
                    });
                } catch (InterruptedException | RejectedExecutionException ignored) { }
            }, "transport-exit").start();
        } catch (Exception | LinkageError e) {
            if (!stopping && reconnectAttempts > 0 && reconnectAttempts < 3 && Settings.prefs(this).getBoolean("remote_desired", false)) {
                handleUnexpectedDrop(id, "Не удалось восстановить туннель");
                return;
            }
            Settings.prefs(this).edit().putBoolean("remote_desired", false).apply();
            finish(id, "Не удалось открыть туннель. Проверьте разрешение VPN и параметры узла");
        }
    }

    private static int reserveLoopbackPort() throws IOException {
        try (ServerSocket reserve = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return reserve.getLocalPort();
        }
    }

    private void startEngine() throws Exception {
        boolean self = Settings.prefs(this).getString("remote_mode", "server").equals("server");
        int port = reserveLoopbackPort();
        String password = UUID.randomUUID().toString();

        JSONObject outbound;
        if (self) {
            JSONObject srv = RemoteVault.read(this, "server");
            String activeUri = srv.optString("active_uri", "");
            if (activeUri.isEmpty()) {
                activeUri = srv.getString("https");
            }
            if (!Python.isStarted()) Python.start(new AndroidPlatform(getApplicationContext()));
            String parsed = Python.getInstance().getModule("remote_nodes")
                .callAttr("parse_subscription", activeUri).toString();
            outbound = new JSONObject(parsed).getJSONArray("nodes").getJSONObject(0).getJSONObject("outbound");
        } else {
            outbound = RemoteSubscriptions.outbound(this);
        }

        String proto = outbound.optString("protocol", "");
        if ("mirage".equals(proto)) {
            String uri = outbound.getJSONObject("settings").getString("uri");
            int miragePort = reserveLoopbackPort();
            mirage = new MirageEngine();
            transportEngine = mirage.start(this, uri, miragePort, password);
            awaitSocks(transportEngine, miragePort, password);
            mirage.ready();

            JSONObject localMirage = new JSONObject().put("address", "127.0.0.1").put("port", miragePort)
                .put("users", new JSONArray().put(new JSONObject().put("user", "local").put("pass", password)));
            JSONObject mirageOut = new JSONObject().put("tag", "remote").put("protocol", "socks")
                .put("settings", new JSONObject().put("servers", new JSONArray().put(localMirage)));
            startXray(port, password, new JSONArray().put(mirageOut), "mirage");
            awaitSocks(engine, port, password);
            startTun(port, password, false, 1380, "SorryRKN · Мираж");
            return;
        }
        if ("naive".equals(proto)) {
            String profile = outbound.getJSONObject("settings").getString("uri");
            naive = new NaiveEngine();
            java.lang.Process naiveProc = naive.start(this, profile, port, password);
            awaitSocks(naiveProc, port, password);
            naive.ready();
            String relay = NaiveEngine.relay(profile);
            if (relay != null) {
                transportEngine = naiveProc;
                int httpsPort = port;
                port = reserveLoopbackPort();
                JSONObject user = new JSONObject().put("id", relay).put("encryption", "none");
                JSONObject peer = new JSONObject().put("address", "relay.sorryrkn.invalid").put("port", 443)
                    .put("users", new JSONArray().put(user));
                JSONObject vlessOut = new JSONObject().put("tag", "remote").put("protocol", "vless")
                    .put("settings", new JSONObject().put("vnext", new JSONArray().put(peer)))
                    .put("streamSettings", new JSONObject().put("network", "tcp").put("security", "none")
                        .put("sockopt", new JSONObject().put("dialerProxy", "https")));
                JSONObject local = new JSONObject().put("address", "127.0.0.1").put("port", httpsPort)
                    .put("users", new JSONArray().put(new JSONObject().put("user", "local").put("pass", password)));
                JSONObject https = new JSONObject().put("tag", "https").put("protocol", "socks")
                    .put("settings", new JSONObject().put("servers", new JSONArray().put(local)));
                startXray(port, password, new JSONArray().put(vlessOut).put(https), "vless");
                awaitSocks(engine, port, password);
                startTun(port, password, false, 1380, "SorryRKN · HTTPS");
            } else {
                engine = naiveProc;
                startTun(port, password, true, 1380, "SorryRKN · HTTPS");
            }
            return;
        }

        int mtu = "hysteria".equals(proto) ? 1360 : 1380;
        startXray(port, password, new JSONArray().put(outbound), proto);
        awaitSocks(engine, port, password);
        startTun(port, password, false, mtu, "SorryRKN · VPN");
    }

    static JSONObject buildXrayConfig(int port, String password, JSONArray baseOutbounds, String proto, JSONArray directDomains) throws JSONException {
        return buildXrayConfig(port, password, baseOutbounds, proto, directDomains, null);
    }

    static JSONObject buildXrayConfig(int port, String password, JSONArray baseOutbounds, String proto, JSONArray directDomains, String directDnsServer) throws JSONException {
        JSONObject account = new JSONObject().put("user", "local").put("pass", password);
        JSONObject settings = new JSONObject().put("auth", "password")
            .put("accounts", new JSONArray().put(account))
            .put("udp", true)
            .put("ip", "127.0.0.1");
        JSONObject listener = new JSONObject()
            .put("tag", "tun-in")
            .put("port", port)
            .put("listen", "127.0.0.1")
            .put("protocol", "socks")
            .put("settings", settings)
            .put("sniffing", new JSONObject()
                .put("enabled", true)
                .put("destOverride", new JSONArray().put("http").put("tls"))
                .put("routeOnly", true));

        JSONArray outbounds = new JSONArray();
        String primaryTag = "remote";
        for (int i = 0; i < baseOutbounds.length(); i++) {
            JSONObject ob = new JSONObject(baseOutbounds.getJSONObject(i).toString());
            if (i == 0) {
                String t = ob.optString("tag", "").trim();
                if (t.isEmpty()) {
                    ob.put("tag", primaryTag);
                } else {
                    primaryTag = t;
                }
            }
            outbounds.put(ob);
        }
        outbounds.put(new JSONObject().put("tag", "direct").put("protocol", "freedom"));
        outbounds.put(new JSONObject().put("tag", "block").put("protocol", "blackhole"));
        outbounds.put(new JSONObject().put("tag", "dns-out").put("protocol", "dns")
            .put("settings", new JSONObject().put("nonIPQuery", "skip")));

        JSONArray dnsServers = new JSONArray();
        JSONArray directDomainPatterns = new JSONArray();
        if (directDomains != null && directDomains.length() > 0) {
            for (int i = 0; i < directDomains.length(); i++) {
                String d = directDomains.optString(i, "").trim();
                if (!d.isEmpty()) directDomainPatterns.put("domain:" + d);
            }
        }
        String directDns = (directDnsServer != null && !directDnsServer.trim().isEmpty())
            ? directDnsServer.trim()
            : "77.88.8.8";
        if (directDomainPatterns.length() > 0) {
            dnsServers.put(new JSONObject()
                .put("address", directDns)
                .put("port", 53)
                .put("domains", directDomainPatterns)
                .put("skipFallback", true));
        }
        // Use TCP DNS over the primary VPN outbound so DNS works reliably across
        // every protocol (including Mirage, VLESS, gRPC, HTTPS relay, Hy2, SS2022)
        // without depending on UDP ASSOCIATE or looping back into dns-out.
        dnsServers.put("tcp://1.1.1.1");
        dnsServers.put("tcp://8.8.8.8");
        JSONObject dns = new JSONObject()
            .put("tag", "dns-internal")
            .put("queryStrategy", "UseIPv4")
            .put("servers", dnsServers);

        JSONArray rules = new JSONArray();
        // CRITICAL: scope dns-out interception strictly to tun-in so Xray's own
        // internal DNS queries (inboundTag=dns-internal) never loop back into dns-out.
        rules.put(new JSONObject()
            .put("type", "field")
            .put("inboundTag", new JSONArray().put("tun-in"))
            .put("port", 53)
            .put("outboundTag", "dns-out"));
        if (directDomainPatterns.length() > 0) {
            rules.put(new JSONObject()
                .put("type", "field")
                .put("inboundTag", new JSONArray().put("dns-internal"))
                .put("network", "udp")
                .put("ip", new JSONArray().put(directDns))
                .put("outboundTag", "direct"));
        }
        rules.put(new JSONObject()
            .put("type", "field")
            .put("inboundTag", new JSONArray().put("dns-internal"))
            .put("outboundTag", primaryTag));
        if (directDomainPatterns.length() > 0) {
            rules.put(new JSONObject()
                .put("type", "field")
                .put("inboundTag", new JSONArray().put("tun-in"))
                .put("domain", directDomainPatterns)
                .put("outboundTag", "direct"));
        }
        // Reject raw public IPv6 destinations immediately so browsers/apps fall back to IPv4 without 20s timeout.
        rules.put(new JSONObject()
            .put("type", "field")
            .put("inboundTag", new JSONArray().put("tun-in"))
            .put("ip", new JSONArray().put("2000::/3"))
            .put("outboundTag", "block"));
        // Block HTTP/3 UDP:443 on TCP-based tunnels while keeping native UDP:443 open on Hysteria2 and Shadowsocks.
        if (!"hysteria".equals(proto) && !"shadowsocks".equals(proto)) {
            rules.put(new JSONObject()
                .put("type", "field")
                .put("inboundTag", new JSONArray().put("tun-in"))
                .put("network", "udp")
                .put("port", 443)
                .put("outboundTag", "block"));
        }

        JSONObject routing = new JSONObject()
            .put("domainStrategy", "AsIs")
            .put("rules", rules);

        return new JSONObject()
            .put("inbounds", new JSONArray().put(listener))
            .put("outbounds", outbounds)
            .put("dns", dns)
            .put("routing", routing)
            .put("log", new JSONObject().put("loglevel", BuildConfig.DEBUG ? "debug" : "none"));
    }

    private String detectPhysicalIpv4Dns() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm == null) return null;
            Network activeNet = cm.getActiveNetwork();
            if (activeNet == null) return null;
            LinkProperties lp = cm.getLinkProperties(activeNet);
            if (lp == null) return null;
            for (InetAddress addr : lp.getDnsServers()) {
                if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                    String ip = addr.getHostAddress();
                    if (ip != null && !ip.startsWith("198.18.")) {
                        return ip;
                    }
                }
            }
        } catch (Exception ignored) { }
        return null;
    }

    private void startXray(int port, String password, JSONArray outbounds, String proto) throws Exception {
        JSONArray directDomains = new JSONArray();
        try { directDomains = UserRules.domains(this, "direct_domains"); } catch (Exception ignored) { }
        JSONObject config = buildXrayConfig(port, password, outbounds, proto, directDomains, detectPhysicalIpv4Dns());
        File exe = new File(getApplicationInfo().nativeLibraryDir, "libxray.so");
        File log = BuildConfig.DEBUG ? new File(getCacheDir(), "remote-engine-test.log") : new File("/dev/null");
        engine = new ProcessBuilder(exe.toString(), "run", "-config", "stdin:").redirectError(log).redirectOutput(log).start();
        try (OutputStream in = engine.getOutputStream()) { in.write(config.toString().getBytes(StandardCharsets.UTF_8)); }
    }

    private void startTun(int port, String password, boolean mapDns, int mtu, String sessionLabel) throws Exception {
        yaml = File.createTempFile("remote-", ".yml", getCacheDir());
        String text = "tunnel:\n  mtu: " + mtu + "\n  ipv4: 198.18.0.1\n  ipv6: 'fd00:1::1'\n" +
            "socks5:\n  address: 127.0.0.1\n  port: " + port + "\n  username: local\n  password: '" + password + "'\n  udp: 'udp'\n" +
            (mapDns ? "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 4096\n" : "") +
            "misc:\n  task-stack-size: 86016\n  max-session-count: 512\n  log-level: error\n";
        try (OutputStream out = new FileOutputStream(yaml)) { out.write(text.getBytes(StandardCharsets.UTF_8)); }
        Builder builder = new Builder().setSession(sessionLabel).setMtu(mtu)
            .addAddress("198.18.0.1", 32).addAddress("fd00:1::1", 128).addRoute("0.0.0.0", 0).addRoute("::", 0)
            .addDnsServer("198.18.0.2").addDisallowedApplication(getPackageName()).setBlocking(false);
        AppExclusions.applyToBuilder(this, builder);
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
        fd = builder.establish();
        if (fd == null) throw new IOException();
        final int descriptor = fd.getFd();
        final java.lang.Process child = engine;
        tunnel = new Thread(() -> {
            NativeTunnel.run(yaml.getPath(), descriptor);
            try {
                worker.execute(() -> {
                    if (engine == child) handleUnexpectedDrop(0, "Интерфейс VPN закрыт");
                });
            } catch (RejectedExecutionException ignored) { }
        }, "remote-tun");
        tunnel.start();
    }

    private void awaitSocks(java.lang.Process proc, int port, String password) throws Exception {
        byte[] auth = password.getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < 60 && proc != null && proc.isAlive(); i++) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress("127.0.0.1", port), 200);
                socket.setSoTimeout(1000);
                OutputStream out = socket.getOutputStream();
                InputStream in = socket.getInputStream();
                out.write(new byte[]{5, 1, 2});
                if (in.read() != 5 || in.read() != 2) throw new IOException();
                out.write(new byte[]{1, 5, 'l', 'o', 'c', 'a', 'l', (byte) auth.length});
                out.write(auth);
                if (in.read() != 1 || in.read() != 0) throw new IOException();
                return;
            } catch (IOException e) { Thread.sleep(100); }
        }
        throw new IOException("VPN listener failed");
    }

    @Override public void onRevoke() {
        stopping = true;
        Settings.prefs(this).edit().putBoolean("remote_desired", false).apply();
        worker.execute(() -> finish(0, ""));
    }

    @Override public void onDestroy() {
        stopping = true;
        unregisterNetworkWatcher();
        worker.execute(this::close);
        worker.shutdown();
        super.onDestroy();
    }

    private void finish(int id, String error) {
        unregisterNetworkWatcher();
        close();
        state(this, error.isEmpty() ? "off" : "error", error);
        stopForeground(STOP_FOREGROUND_REMOVE);
        if (id == 0) stopSelf(); else stopSelfResult(id);
    }

    private void close() {
        active = false;
        connectedSinceElapsed = 0;
        if (engine != null) {
            engine.destroyForcibly();
            try { engine.waitFor(1, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            engine = null;
        }
        if (transportEngine != null) {
            transportEngine.destroyForcibly();
            try { transportEngine.waitFor(1, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            transportEngine = null;
        }
        if (tunnel != null) {
            while (tunnel.isAlive()) {
                NativeTunnel.quit();
                try { tunnel.join(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
            }
            tunnel = null;
        }
        if (fd != null) { try { fd.close(); } catch (IOException ignored) { } fd = null; }
        if (yaml != null) { yaml.delete(); yaml = null; }
        if (naive != null) { naive.close(); naive = null; }
        if (mirage != null) { mirage.close(); mirage = null; }
    }
}
