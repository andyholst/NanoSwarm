Feature: NanoSwarm post-merge plugin validation acceptance criteria
  As a NanoSwarm maintainer
  I want every acceptance criterion to have a test
  So that the PR is verified

  @serial
  Scenario: Post-merge plugin reinstall and pentest validation are documented
    Given a merged PR and the latest upstream main
    When the agent behavior file is read
    Then Post-merge plugin reinstall and pentest validation are documented
