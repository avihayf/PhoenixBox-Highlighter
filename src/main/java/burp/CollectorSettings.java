package burp;

import burp.api.montoya.persistence.PersistedObject;

/** Only configuration is stored; enabling collection is always an explicit action. */
final class CollectorSettings {
    private static final String TARGET = "organizerCollector.target";
    private static final String INCLUDE_ROOT = "organizerCollector.includeRoot";
    private final PersistedObject project;

    record Config(String target, boolean includeRoot) {
        DomainScope scope() { return DomainScope.parse(target, includeRoot); }
        Config canonical() {
            DomainScope scope = scope();
            return new Config(scope.pattern(), scope.includeRoot());
        }
    }

    CollectorSettings(PersistedObject project) { this.project = project; }

    Config load() {
        String target = project.getString(TARGET);
        if (target != null) {
            try {
                return new Config(target, Boolean.TRUE.equals(project.getBoolean(INCLUDE_ROOT))).canonical();
            } catch (IllegalArgumentException e) {
                // Invalid saved input must never activate a broad scope.
            }
        }
        return new Config("", false);
    }

    void save(Config config) {
        Config valid = config.canonical();
        project.setBoolean(INCLUDE_ROOT, valid.includeRoot());
        project.setString(TARGET, valid.target());
    }
}
