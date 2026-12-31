Feature: NanoSwarm plugin security and localization
  As a NanoSwarm maintainer
  I want the plugin to render safely and validate through Omarchy
  So that dynamic text, network data, and bar integration remain controlled

  @serial
  Scenario: Required plugin structure and manifest fields are valid
    Given the plugin root and manifest
    When the manifest and entry points are read
    Then the required plugin structure and manifest fields are valid

  @serial
  Scenario: Horizontal, vertical, and transparent bars use the scoped bar API
    Given the orientation and foreground bindings
    When the QML sources are read
    Then horizontal vertical and transparent bars use the scoped bar API

  @serial
  Scenario: Every plugin-owned text element uses plain text
    Given the plugin text elements
    When the QML text blocks are read
    Then every plugin-owned text element uses plain text

  @serial
  Scenario: Dynamic tooltip and notification text is neutralized
    Given markup-shaped text sinks
    When the tooltip and notification sources are read
    Then dynamic tooltip and notification text is neutralized

  @serial
  Scenario: Downloaded collections, strings, identifiers, and timestamps are bounded
    Given the package metadata implementation
    When packages.rs is read
    Then downloaded collections strings identifiers and timestamps are bounded

  @serial
  Scenario: Live lookups use fixed HTTPS sources with timeouts and size limits
    Given the live lookup implementation
    When the live lookup sources are read
    Then live lookups use fixed HTTPS sources with timeouts and size limits

  @serial
  Scenario: Plugin strings use Commons.Translations with flat catalogs and fallback
    Given the translation catalogs and QML bindings
    When the catalogs and QML sources are read
    Then plugin strings use Commons.Translations with flat catalogs and fallback

  @serial
  Scenario: The plugin uses the scoped facade without raw host identity or IPC internals or a second Quickshell
    Given the QML runtime integration
    When the runtime QML sources are read
    Then the plugin uses the scoped facade without raw host identity or IPC internals or a second Quickshell

  @serial
  Scenario: Plugin validation, installation, and rendering stages are present
    Given the validation stages
    When the Makefile and pipeline are read
    Then plugin validation installation and rendering stages are present
