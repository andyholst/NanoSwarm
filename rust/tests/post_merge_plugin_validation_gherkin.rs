//! Cucumber scenario for post-merge plugin reinstall and pentest validation.

use std::{
    fs,
    path::{Path, PathBuf},
};

use cucumber::{World as _, given, then, when};

#[derive(Debug, Default, cucumber::World)]
struct PostMergePluginValidationWorld {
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
fn given_merged_pr(world: &mut PostMergePluginValidationWorld) {
    world.repo_root = repo_root();
}

#[when("the agent behavior file is read")]
fn read_agent_behavior(world: &mut PostMergePluginValidationWorld) {
    world.agents = fs::read_to_string(world.repo_root.join("AGENTS.md")).expect("read AGENTS.md");
}

#[then("Post-merge plugin reinstall and pentest validation are documented")]
fn post_merge_rule_is_documented(world: &mut PostMergePluginValidationWorld) {
    for needle in [
        "After a PR is merged, fetch and rebase or fast-forward the local `main` onto the latest upstream `main`",
        "complete CLI/plugin reinstall and enablement validation",
        "run `make plugin-test`",
        "run `make test`",
        "`agent_pentest_gherkin`",
        "clean up the related worktree and merged local branch",
    ] {
        assert!(
            world.agents.contains(needle),
            "missing post-merge validation rule: {needle}"
        );
    }
}

fn main() {
    let feature = repo_root()
        .join("features/post_merge_plugin_validation.feature")
        .to_string_lossy()
        .to_string();
    futures::executor::block_on(PostMergePluginValidationWorld::run(feature));
}
