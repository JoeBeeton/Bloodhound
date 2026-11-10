package org.freedonia.bloodhound.worker.jobpoll;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * Buffer of log lines emitted on behalf of one executing job - paired with
 * {@link JobLogCaptureAppender} (a Logback appender registered alongside the default console one,
 * see {@link JobLogCaptureInstaller}) which feeds every log event this JVM produces through
 * {@link #record}.
 *
 * <p>A job's lines now come from TWO threads, which is why this is a shared {@link Session}
 * object reached through a thread-local rather than the plain thread-local list it used to be.
 * {@link JobPollingLoop} used to call {@code module.execute()} inline on its own polling thread,
 * so "the buffer of the current thread" and "the buffer of the current job" were the same thing.
 * Since the per-job deadline was added the module runs on a dedicated job thread while the
 * polling thread waits for it (see JobPollingLoop's class javadoc), and both need to land in the
 * same captured log: the job thread carries everything the module itself logs, the polling thread
 * carries the "starting execution" line and - the case that matters most - the lines explaining
 * that a job hit its deadline and what was done about it. Each thread {@link #attach}es the same
 * session; a thread with nothing attached (the heartbeat sender, Spring's scheduling
 * infrastructure, a module's own short-lived helper pools) still has no active buffer, so its log
 * lines are ignored exactly as before rather than bleeding into a job's captured output.
 *
 * <p>{@link Session#finish()} closes the session as well as returning its lines. A job abandoned
 * at its deadline may leave its thread running for a while (that is the whole reason the deadline
 * exists); anything it logs after its failure has been reported is dropped instead of growing a
 * buffer nobody will ever read.
 *
 * <p>Added specifically to close a real diagnosability gap found live: a scan module failure's
 * persisted error_detail was often a terse wrapper message with no way to see what actually
 * happened during execution (e.g. ZAP's spider/active-scan progress) without shelling into the
 * worker container and grepping its stdout for the right time window.
 */
public final class JobLogCapture {

    /** Bounds a single job's captured log - a runaway/looping module logging thousands of lines
     * shouldn't turn one job's report into an unbounded payload. Oldest lines drop first, since a
     * diagnostic read cares most about what happened right before the job ended. */
    private static final int MAX_LINES = 500;

    private static final ThreadLocal<Session> CURRENT = new ThreadLocal<>();

    private JobLogCapture() {}

    /** One job's captured log. Safe to append to from any number of threads. */
    public static final class Session {

        private final Deque<String> lines = new ArrayDeque<>();
        private boolean finished;

        private Session() {}

        private synchronized void add(String line) {
            if (finished) {
                return;
            }
            if (lines.size() >= MAX_LINES) {
                lines.removeFirst();
            }
            lines.addLast(line);
        }

        /** The captured lines, oldest first. Closes the session: later {@link #record} calls from a thread still attached to it are dropped. Returns an empty list if called again. */
        public synchronized List<String> finish() {
            List<String> captured = new ArrayList<>(lines);
            lines.clear();
            finished = true;
            return captured;
        }
    }

    /** Starts a new session and attaches the calling thread to it. */
    public static Session begin() {
        Session session = new Session();
        CURRENT.set(session);
        return session;
    }

    /** Routes the calling thread's log lines into {@code session} until {@link #detach()}. */
    public static void attach(Session session) {
        CURRENT.set(session);
    }

    /** Callers must not leak a stale session into whatever this thread does next - always paired with {@link #begin}/{@link #attach} in a finally. */
    public static void detach() {
        CURRENT.remove();
    }

    public static void record(String line) {
        Session session = CURRENT.get();
        if (session != null) {
            session.add(line);
        }
    }
}
