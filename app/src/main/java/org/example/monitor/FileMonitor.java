package org.example.monitor;

import org.example.config.MonitorTarget;
import org.example.config.PageTarget;
import org.example.plugin.PluginRegistry;
import org.example.plugin.hash.HashPlugin;
import org.example.plugin.source.SourcePlugin;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.Scanner;

/**
 * checks a target, finds its files, hashes them, compares with the saved hashes,
 * raises alerts for anything new/changed/deleted, then saves the new hashes.
 */
public class FileMonitor{

    private final PluginRegistry registry;
    private final HashStore store;
    private final AlertLogger alerts;
    private final Scanner in = new Scanner(System.in);

    public FileMonitor(PluginRegistry registry, HashStore store, AlertLogger alerts){
        this.registry = registry;
        this.store = store;
        this.alerts = alerts;
    }

    /** @return number of alerts raised */
    public int check(MonitorTarget target) throws IOException {
        String id = target.getId() != null ? target.getId() : target.getPath();
        SourcePlugin source = registry.selectSourcePlugin(target);
        HashPlugin hasher = registry.selectHashPlugin(target);

        int depth = 0;
        List<String> domains = List.of();
        if (target instanceof PageTarget page) {
            depth = page.getCrawlSettings().getDepth();
            domains = page.getCrawlSettings().getAllowedDomains();
        }

        //hashes everything
        Map<String, String> now = new TreeMap<>();
        for (String uri : source.discover(target.getPath(), depth, domains, target.getMonitoredExtensions())){
            now.put(uri, hasher.hash(source.fetch(uri)));
        }

        //compare with last saved hashes
        Map<String, String> saved = store.load(id);
        int changes = 0;

        if (saved == null){
            System.out.println("[" + id + "] Baseline saved for " + now.size() + " files.");
        } 
        else{
            for (Map.Entry<String, String> f : now.entrySet()){
                String old = saved.get(f.getKey());
                if (old == null){
                    alerts.alert(id, "NEW:", f.getKey());
                    changes++;
                } 
                else if (!old.equals(f.getValue())){
                    alerts.alert(id, "CHANGED:", f.getKey());
                    changes++;
                }
            }
            for (String uri : saved.keySet()){
                if (!now.containsKey(uri)){
                    alerts.alert(id, "DELETED:", uri);
                    changes++;
                }
            }
            if (changes == 0){
                System.out.println("[" + id + "] No changes.");
            }
        }

        if (saved == null){
            store.save(id, now);
        } 
        else if (changes > 0 && askAccept(id)){
            store.save(id, now);
            System.out.println("[" + id + "] Baseline updated.");
        } 
        else if (changes > 0){
            System.out.println("[" + id + "] Baseline NOT updated. These changes will alert again next run.");
        }
        return changes;
    }

    private boolean askAccept(String id){
        System.out.print("[" + id + "] Are these changes intentional? Save as the new baseline? (y/n): ");
        return in.hasNextLine() && in.nextLine().trim().equalsIgnoreCase("y");
    }
}