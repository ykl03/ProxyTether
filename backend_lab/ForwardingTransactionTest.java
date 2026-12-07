package com.proxyTether.session;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static com.proxyTether.session.ForwardingTransaction.Gate;
import static com.proxyTether.session.ForwardingTransaction.Presence;
import static com.proxyTether.session.ForwardingTransaction.Result;

public final class ForwardingTransactionTest {
    private static final ForwardingPlan PLAN = new ForwardingPlan(new SessionGate.Link("wlan2", 77),
            new SessionGate.Link("tun0", 32), "192.168.43.1/24", "172.19.0.2", "A9017B03EA2C", 18390);
    private static int checks;

    private static void require(boolean v, String message) {
        if (!v) throw new AssertionError(message);
        ++checks;
    }

    private static final class FakeKernel implements ForwardingTransaction.Kernel {
        final List<ForwardingPlan.Change> all = new ArrayList<>();
        final List<String> actions = new ArrayList<>();
        final Set<String> present = new HashSet<>();
        String failure;
        boolean failAfter;
        boolean topology = true;
        boolean apGone;
        boolean cannotClose;
        boolean gateUnknown;
        boolean open;
        FakeKernel() { all.addAll(PLAN.guards()); all.addAll(PLAN.routes()); }
        @Override public boolean topologyMatches(ForwardingPlan p) { return topology; }
        @Override public boolean readyToOpen(ForwardingPlan p) {
            return all.stream().allMatch(c -> present.contains(c.id()));
        }
        @Override public boolean ownedApGone(ForwardingPlan p) { return apGone; }
        @Override public Presence inspect(ForwardingPlan.Change c) {
            return present.contains(c.id()) ? Presence.PRESENT : Presence.ABSENT;
        }
        @Override public Gate inspectGate(ForwardingPlan p) {
            return gateUnknown ? Gate.UNKNOWN : !present.contains("initial-closed-gate") ? Gate.ABSENT
                    : open ? Gate.OPEN : Gate.CLOSED;
        }
        @Override public void run(List<String> argv) {
            if (argv.equals(PLAN.gate().apply())) {
                apply(PLAN.gate().id(), () -> { open = true; });
                actions.add("gate-open");
            } else if (argv.equals(PLAN.gate().undo())) {
                if (cannotClose) throw new IllegalStateException("close denied");
                actions.add("gate-close");
                open = false;
            } else {
                for (var c : all) {
                    if (argv.equals(c.apply())) {
                        apply(c.id(), () -> { present.add(c.id()); });
                        return;
                    }
                    if (argv.equals(c.undo())) {
                        if (open) throw new AssertionError("undo performed while gate open");
                        actions.add("undo:" + c.id());
                        present.remove(c.id());
                        return;
                    }
                }
                throw new AssertionError("unknown command " + argv);
            }
        }
        void apply(String id, Runnable change) {
            actions.add("apply:" + id);
            if (id.equals(failure) && !failAfter) throw new IllegalStateException("failure before " + id);
            change.run();
            if (id.equals(failure) && failAfter) throw new IllegalStateException("timeout after " + id);
        }
    }

    public static void main(String[] args) {
        require(PLAN.guards().stream().filter(c -> c.apply().contains("unreachable")).count() == 2, "both families have terminal rule");
        require(PLAN.routes().stream().filter(c -> c.apply().contains("DNAT")).count() == 2, "TCP and UDP DNS scoped");
        for (var c : PLAN.routes()) {
            if (c.apply().contains("ACCEPT")) {
                require(c.apply().contains("tun0") && c.apply().contains("wlan2"), "exact interface pair: " + c.id());
            }
            if (c.apply().contains("-I")) require(!c.undo().contains("1"), "never remove by rule index: " + c.id());
        }
        for (String bad : new String[]{"192.168.43.53", "127.0.0.1", "192.168.1.1;ps", "224.0.0.1", "fe80::1"}) {
            try {
                new ForwardingPlan(new SessionGate.Link("wlan2",77), new SessionGate.Link("tun0",32),
                        "192.168.43.1/24", bad, "A9017B03EA2C", 18390);
                throw new AssertionError("Accepted DNS " + bad);
            } catch (IllegalArgumentException expected) { ++checks; }
        }
        FakeKernel success = new FakeKernel();
        var tx = new ForwardingTransaction(PLAN, success);
        require(tx.start() == Result.ACTIVE && success.open, "complete activation");
        require(tx.retire() == Result.RETIRED_NEEDS_AP_RELEASE && !success.open, "close before route cleanup");
        require(success.present.size() == PLAN.guards().size(), "guards remain after close while AP present");
        require(tx.finishAfterApRelease() == Result.STOP_REQUIRED, "live AP cannot release guards");
        require(success.present.size() == PLAN.guards().size(), "guards unchanged");
        success.apGone = true;
        require(tx.finishAfterApRelease() == Result.CLEAN && success.present.isEmpty(), "cleanup after AP absence");

        // Simulate a failure before every mutation, then the subtler case where it commits and the tool times out.
        var sequence = new ArrayList<>(success.all);
        sequence.add(PLAN.gate());
        for (var step : sequence) {
            for (boolean after : new boolean[]{false, true}) {
                FakeKernel k = new FakeKernel();
                k.failure = step.id();
                k.failAfter = after;
                var f = new ForwardingTransaction(PLAN, k);
                require(f.start() != Result.ACTIVE && !k.open, "never active after failure " + step.id());
                k.apGone = true;
                require(f.finishAfterApRelease() == Result.CLEAN && k.present.isEmpty(), "journal rollback " + step.id());
            }
        }
        FakeKernel collision = new FakeKernel();
        collision.present.add("ap-v4-terminal");
        var c = new ForwardingTransaction(PLAN, collision);
        require(c.start() != Result.ACTIVE && collision.actions.isEmpty(), "never edit colliding unowned state");
        collision.apGone = true;
        require(c.finishAfterApRelease() == Result.CLEAN && collision.present.size() == 1, "retain colliding unowned state");

        FakeKernel cannotClose = new FakeKernel();
        var t = new ForwardingTransaction(PLAN, cannotClose);
        require(t.start() == Result.ACTIVE, "active for retirement fault injection");
        int actions = cannotClose.actions.size();
        cannotClose.cannotClose = true;
        require(t.retire() == Result.STOP_REQUIRED && cannotClose.actions.size() == actions, "can't close: do not tear down routes");
        cannotClose.apGone = true;
        cannotClose.gateUnknown = true;
        require(t.finishAfterApRelease() == Result.STOP_REQUIRED, "unknown gate is not absent");
        cannotClose.gateUnknown = false;
        cannotClose.cannotClose = false;
        require(t.finishAfterApRelease() == Result.CLEAN && cannotClose.present.isEmpty(), "cleanup once verified");
        System.out.println("PASS " + checks + " plan and rollback checks");
    }
}
