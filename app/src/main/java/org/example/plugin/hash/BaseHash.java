package org.example.plugin.hash;

import org.example.config.MonitorTarget;
import org.example.config.PageTarget;
import org.example.monitor.HashStore;
import org.example.plugin.PluginRegistry;
import org.example.plugin.source.SourcePlugin;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * saves a target's current file hashes as its new base hash.
 */
public class BaseHash{

    private final PluginRegistry registry;
    private final HashStore store;

    public BaseHash(PluginRegistry registry, HashStore store){
        this.registry = registry;
        this.store = store;
    }

    public void update(MonitorTarget target) throws IOException{
        String id = target.getId() != null ? target.getId() : target.getPath();
        SourcePlugin source = registry.selectSourcePlugin(target);
        HashPlugin hasher = registry.selectHashPlugin(target);

        int depth = 0;
        List<String> domains = List.of();
        if (target instanceof PageTarget page){
            depth = page.getCrawlSettings().getDepth();
            domains = page.getCrawlSettings().getAllowedDomains();
        }

        Map<String, String> now = new TreeMap<>();
        for (String uri : source.discover(target.getPath(), depth, domains, target.getMonitoredExtensions())){
            now.put(uri, hasher.hash(source.fetch(uri)));
        }

        store.save(id, now);
        System.out.println("[" + id + "] Base Hash updated for " + now.size() + " files.");
    }
}