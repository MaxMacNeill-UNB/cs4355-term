package org.example.monitor;

import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import org.example.config.MonitorTarget;
import org.example.config.TargetPeriod;

public class MonitorRunner { //schedules checks for each target
    private final FileMonitor monitor;
    private final MonitorTarget[] targets;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();

    public MonitorRunner(FileMonitor monitor, MonitorTarget[] targets) {
        this.monitor = monitor;
        this.targets = targets;
    }

    public void runOnce() {
        for (MonitorTarget target : targets) {
            try {
                monitor.check(target);
            } catch (IOException e) {
                System.err.println("Failed to check " + target.getId() + ": " + e.getMessage());
            }
        }
    }

    public void start() {
        for (MonitorTarget target : targets) {
            TargetPeriod period = target.getPeriod();

            if (period != null && period.isCron()) {
                throw new IllegalArgumentException(
                        "Cron scheduling is not supported yet: " + period.getRaw());
            }
        }

        for (MonitorTarget target : targets) {
            TargetPeriod period = target.getPeriod();

            if (period == null) {
                scheduler.execute(() -> checkTarget(target));
            } else {
                long delay = period.getDuration().orElseThrow().toMillis();

                scheduler.scheduleWithFixedDelay(
                        () -> checkTarget(target),
                        0,
                        delay,
                        TimeUnit.MILLISECONDS
                );
            }
        }
    }

    public void stop() {
        scheduler.shutdown();
    }

    private void checkTarget(MonitorTarget target) {
        try {
            monitor.check(target);
        } catch (IOException e) {
            System.err.println("Failed to check " + target.getId() + ": " + e.getMessage());
        }
    }

}