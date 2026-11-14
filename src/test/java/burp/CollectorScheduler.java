package burp;

import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import static org.mockito.Mockito.mock;

/** Executes deterministic worker steps on the test thread (including Burp factory mocks). */
final class CollectorScheduler extends ScheduledThreadPoolExecutor {
    final Queue<Runnable> tasks = new ConcurrentLinkedQueue<>();
    Runnable tick;
    CollectorScheduler() { super(1); }
    @Override public void execute(Runnable task) { tasks.add(task); }
    @Override public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, long initial, long delay, TimeUnit unit) {
        tick = task;
        return mock(ScheduledFuture.class);
    }
    void drain() {
        for (int n = 0; !tasks.isEmpty(); n++) {
            if (n > 10000) throw new AssertionError("worker did not become idle");
            tasks.remove().run();
        }
    }
    void pulse() { if (tick != null) tick.run(); drain(); }
}
