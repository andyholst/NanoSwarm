//! Cucumber scenario for the merged-PR worktree cleanup rule.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct WorktreeCleanupWorld {
    repo_root: PathBuf,
    agents: String,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

#[given("a merged PR and the latest upstream main")]
fn given_merged_pr(world: &mut WorktreeCleanupWorld) {
    world.repo_root = repo_root();
}

#[when("the agent behavior file is read")]
fn read_agent_behavior(world: &mut WorktreeCleanupWorld) {
    world.agents = fs::read_to_string(world.repo_root.join("AGENTS.md")).expect("read AGENTS.md");
}

#[then("the cleanup rule is documented")]
fn cleanup_rule_is_documented(world: &mut WorktreeCleanupWorld) {
    assert!(world.agents.contains(
        "After a PR is merged, clean up its related worktree and any merged local branch after fetching or pulling the latest upstream `main`"
    ));
}

fn main() {
    let feature = repo_root()
        .join("features/worktree_cleanup.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(WorktreeCleanupWorld::run(feature));
}
