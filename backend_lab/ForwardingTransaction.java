package com.proxyTether.session;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/** Single-worker runtime transaction. The adapter must prove exact readbacks. */
public final class ForwardingTransaction {
    public enum Presence { PRESENT, ABSENT, UNKNOWN }
    public enum Gate { OPEN, CLOSED, ABSENT, UNKNOWN }
    public enum Result { ACTIVE, RETIRED_NEEDS_AP_RELEASE, STOP_REQUIRED, CLEAN }

    public interface Kernel {
        /** Check AP/VPN identity, local-only ownership, existing rules, hardware/BPF and forwarding. */
        boolean topologyMatches(ForwardingPlan plan);
        /** Check live effective rule order, not only existence; intended private table must be exclusive. */
        boolean readyToOpen(ForwardingPlan plan);
        /** Check current AP and absence of any matching or replacement interface before teardown. */
        boolean ownedApGone(ForwardingPlan plan);
        Presence inspect(ForwardingPlan.Change change);
        Gate inspectGate(ForwardingPlan plan);
        void run(List<String> argv);
    }

    private final ForwardingPlan plan;
    private final Kernel kernel;
    private final List<ForwardingPlan.Change> guardJournal = new ArrayList<>();
    private final List<ForwardingPlan.Change> routeJournal = new ArrayList<>();
    private boolean attempted;
    private boolean gateMayBeOpen;
    private boolean retired;
    private String reason;

    public ForwardingTransaction(ForwardingPlan plan, Kernel kernel) {
        this.plan = Objects.requireNonNull(plan);
        this.kernel = Objects.requireNonNull(kernel);
    }

    public String reason() { return reason; }

    public Result start() {
        if (attempted || retired) throw new IllegalStateException("Create a new verified session for each start");
        attempted = true;
        try {
            assertTopology();
            // Prove no unowned rules before the first mutation. Probe failures are not ABSENT.
            requireAbsent(plan.guards());
            requireAbsent(plan.routes());
            install(plan.guards(), guardJournal);
            if (kernel.inspectGate(plan) != Gate.CLOSED) throw new Failure("Closed gate not verified");
            assertTopology();
            install(plan.routes(), routeJournal);
            assertTopology();
            if (!kernel.readyToOpen(plan) || kernel.inspectGate(plan) != Gate.CLOSED) {
                throw new Failure("Effective rule order or staged routes not verified");
            }
            // Record uncertainty before the command, in case it times out after applying.
            gateMayBeOpen = true;
            kernel.run(plan.gate().apply());
            if (kernel.inspectGate(plan) != Gate.OPEN) throw new Failure("Open gate not verified");
            assertTopology();
            return Result.ACTIVE;
        } catch (RuntimeException error) {
            reason = error.getMessage();
            return retire();
        }
    }

    /** Close the gate first; caller releases only its own LocalOnlyHotspot reservation next. */
    public Result retire() {
        retired = true;
        try {
            if (gateMayBeOpen) {
                if (kernel.inspectGate(plan) != Gate.CLOSED) kernel.run(plan.gate().undo());
                if (kernel.inspectGate(plan) != Gate.CLOSED) return Result.STOP_REQUIRED;
                gateMayBeOpen = false;
            }
            if (!undo(routeJournal)) return Result.STOP_REQUIRED;
            return Result.RETIRED_NEEDS_AP_RELEASE;
        } catch (RuntimeException error) {
            if (reason == null) reason = error.getMessage();
            return Result.STOP_REQUIRED;
        }
    }

    /** If cleanup was interrupted, call again after confirming the AP interface is gone. */
    public Result finishAfterApRelease() {
        retired = true;
        try {
            if (!kernel.ownedApGone(plan)) return Result.STOP_REQUIRED;
            // No live client is possible. Close if the private chain is still present.
            if (gateMayBeOpen) {
                Gate state = kernel.inspectGate(plan);
                if (state == Gate.OPEN) {
                    kernel.run(plan.gate().undo());
                    state = kernel.inspectGate(plan);
                }
                if (state != Gate.CLOSED && state != Gate.ABSENT) return Result.STOP_REQUIRED;
                gateMayBeOpen = false;
            }
            return undo(routeJournal) && undo(guardJournal) ? Result.CLEAN : Result.STOP_REQUIRED;
        } catch (RuntimeException error) {
            if (reason == null) reason = error.getMessage();
            return Result.STOP_REQUIRED;
        }
    }

    private void assertTopology() {
        if (!kernel.topologyMatches(plan)) throw new Failure("AP, TUN or platform proof changed");
    }

    private void requireAbsent(List<ForwardingPlan.Change> changes) {
        for (var c : changes) {
            if (kernel.inspect(c) != Presence.ABSENT) throw new Failure("Rule absent not verified: " + c.id());
        }
    }

    private void install(List<ForwardingPlan.Change> changes, List<ForwardingPlan.Change> journal) {
        for (var c : changes) {
            if (kernel.inspect(c) != Presence.ABSENT) throw new Failure("Rule collision: " + c.id());
            journal.add(c);
            kernel.run(c.apply());
            if (kernel.inspect(c) != Presence.PRESENT) throw new Failure("Rule applied not verified: " + c.id());
        }
    }

    private boolean undo(List<ForwardingPlan.Change> journal) {
        for (int i = journal.size() - 1; i >= 0; --i) {
            var c = journal.get(i);
            Presence present = kernel.inspect(c);
            if (present == Presence.UNKNOWN) return false;
            if (present == Presence.PRESENT) kernel.run(c.undo());
            if (kernel.inspect(c) != Presence.ABSENT) return false;
            journal.remove(i);
        }
        return true;
    }

    private static final class Failure extends IllegalStateException {
        Failure(String message) { super(message); }
    }
}
