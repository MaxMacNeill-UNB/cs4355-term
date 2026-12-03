
package org.example;

import java.nio.file.Path;

import org.example.config.ConfigParser;
import org.example.config.MonitorTarget;
import org.example.monitor.AlertLogger;
import org.example.monitor.FileMonitor;
import org.example.monitor.HashStore;
import org.example.monitor.MonitorRunner;
import org.example.plugin.PluginRegistry;

public class RunnerMain { //reads yml creates objects; java RunnerMain runner-test.yml

    public static void main(String[] args) throws Exception {

        if (args.length < 1) {
            System.out.println("Usage: RunnerMain <config.yml>");
            return;
        }

        MonitorTarget[] targets = new ConfigParser().parse(Path.of(args[0]));

        FileMonitor monitor = new FileMonitor(
            PluginRegistry.withDefaults(),
            new HashStore(Path.of("hashes.json")),
            new AlertLogger(Path.of("alerts.log"))
        );

        MonitorRunner runner = new MonitorRunner(monitor, targets);
        runner.start();
    }
}
