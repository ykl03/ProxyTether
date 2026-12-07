package com.proxyTether.session;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Bounded root command execution for a dedicated worker thread; never call from UI/Binder thread. */
public final class SafeRoot {
    private static final int LIMIT = 2 * 1024 * 1024;
    /** Default bound for a short probe. */
    private static final long DEADLINE_MS = 12000L;
    /**
     * Bound for a full transaction. It contains its own waits (up to 45 s for the hotspot to go
     * away and 60 s for it to come up), so a 12 s parent bound would kill a child that is working
     * correctly. Kept below the platform's own ANR-scale limits while allowing the script's
     * declared worst case.
     */
    private static final long TRANSACTION_MS = 150000L;

    /** Bound used for a full transaction, exposed so callers can match it. */
    public static long transactionBound() {
        return TRANSACTION_MS;
    }

    public static final class Result {
        public final int code;
        public final String out;
        private Result(int code, String out) { this.code = code; this.out = out; }
    }

    private SafeRoot() { }

    public static Result exec(String trustedScript) {
        return exec(trustedScript, DEADLINE_MS);
    }

    /** Runs a full arm/retire script with a bound that fits its internal waits. */
    public static Result transaction(String trustedScript) {
        return exec(trustedScript, TRANSACTION_MS);
    }

    public static Result exec(String trustedScript, long deadlineMs) {
        if (trustedScript == null || trustedScript.isEmpty()) throw new IllegalArgumentException("Missing root command");
        if ("main".equals(Thread.currentThread().getName())) throw new IllegalStateException("Root command on main thread");
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", trustedScript).redirectErrorStream(true).start();
            final Process child = process;
            final ByteArrayOutputStream output = new ByteArrayOutputStream();
            final AtomicReference<IOException> readerError = new AtomicReference<IOException>();
            Thread drain = new Thread(() -> {
                try (InputStream stream = child.getInputStream()) {
                    byte[] chunk = new byte[4096];
                    int count;
                    while ((count = stream.read(chunk)) != -1) {
                        if (output.size() + count > LIMIT) {
                            readerError.set(new IOException("Root command output exceeded limit"));
                            child.destroyForcibly();
                            break;
                        }
                        output.write(chunk, 0, count);
                    }
                } catch (IOException failure) { readerError.compareAndSet(null, failure); }
            }, "ProxyTether-root-output");
            drain.setDaemon(true);
            drain.start();
            if (!process.waitFor(deadlineMs, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                throw new IllegalStateException("Root command timed out");
            }
            drain.join(1000);
            if (drain.isAlive()) throw new IllegalStateException("Root output could not be drained");
            if (readerError.get() != null) throw new IllegalStateException("Root output unavailable", readerError.get());
            return new Result(process.exitValue(), new String(output.toByteArray(), StandardCharsets.UTF_8));
        } catch (IOException error) {
            // The common real-world cause is that the root manager has not granted this app
            // superuser yet: su either cannot be executed or exits immediately. Say that in
            // terms the user can act on, rather than surfacing a raw IOException.
            throw new IllegalStateException("未获得 root 授权：请在 root 管理器（KernelSU/Magisk）中允许 ProxyTether 使用超级用户", error);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Root command interrupted", error);
        } finally {
            if (process != null) process.destroy();
        }
    }
}
