Feature: NanoSwarm merged-PR worktree cleanup acceptance criteria
  As a NanoSwarm maintainer
  I want every acceptance criterion to have a test
  So that the PR is verified

  @serial
  Scenario: Merged PR worktree cleanup is documented
    Given a merged PR and the latest upstream main
    When the agent behavior file is read
    Then the cleanup rule is documented
