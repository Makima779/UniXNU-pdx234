#pragma once
// Single owner: the phase-5 pump. Idle M2 is entered by the MHI core only.
// IO methods never touch the endpoint unless the root reports a live link.
struct WifiL1 {
    enum { Off, Waiting, Active, Verifying, Fault, RestorePending };
    unsigned state, good, savedRC, savedEP;
    uint64_t last, idle, deadline;
    bool armed, failed;
    template<class IO> void tick(IO &io, bool request, bool busy, uint64_t now) {
        bool gap = last && now - last >= 100000000ull;
        last = now;
        if (!request) { failed = false; idle = 0; deadline = 0; }
        if (!armed && (!request || failed)) { state = failed ? Fault : Off; return; }
        // A config read at the EP can itself take the link out of L1.
        // Sample only DBI and host-side MHI state while the lease is idle.
        const bool live = io.rootUp();
        const unsigned m = live ? io.mode() : 0;
        const bool valid = live && (m == 2 || m == 4);
        if (armed && !valid) failed = true;
        if (armed && !failed && request && valid && !busy && !gap && m == 4 && io.quiet()) {
            state = Active;
            return;
        }
        if (armed && valid && !io.match(2, 2)) failed = true;
        if (armed) {
            // Disable downstream port first. Keep a retry obligation on failure.
            if (!io.restore(savedRC, savedEP)) {
                failed = true; state = RestorePending; return;
            }
            armed = false;
            idle = 0;
            if (request && m == 4 && !failed) {
                io.wake();
                deadline = now + 100000000ull;
            }
        }
        if (deadline) {
            if (!valid || now >= deadline) failed = true;
            else if (m == 2) { ++good; deadline = 0; }
            else { state = Verifying; return; }
        }
        if (!request || failed) { state = failed ? Fault : Off; return; }
        state = Waiting;
        if (busy || gap || m != 4 || !io.quiet()) { idle = 0; return; }
        if (!idle) idle = now;
        if (now - idle < 20000000ull) return;
        if (!io.capable() || !io.match(0, 0)) { failed = true; state = Fault; return; }
        savedRC = savedEP = 0;
        armed = true;
        if (!io.enable()) {
            failed = true;
            armed = !io.restore(savedRC, savedEP);
            state = armed ? RestorePending : Fault;
        } else state = Active;
    }
};
