use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SwarmTaskStatus {
    Queued,
    Running,
    Testing,
    Passed,
    Failed,
    Merged,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmTask {
    pub id: String,
    pub title: String,
    pub branch: String,
    pub worktree_path: String,
    pub status: SwarmTaskStatus,
    pub prompt: String,
    pub created_at: String,
    pub diff_summary: String,
    pub test_output: Option<String>,
}

pub type SwarmWorktreeTask = SwarmTask;

pub struct WorktreeSwarmManager {
    workspace_root: PathBuf,
    tasks: Arc<Mutex<HashMap<String, SwarmTask>>>,
    build_sem: Arc<tokio::sync::Semaphore>,
    merge_lock: Arc<Mutex<()>>,
}

impl WorktreeSwarmManager {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            tasks: Arc::new(Mutex::new(HashMap::new())),
            // Serialize heavy cargo checks (1 at a time) so 8GB/dual-core hosts never thrash
            build_sem: Arc::new(tokio::sync::Semaphore::new(1)),
            merge_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Spawns an isolated parallel git worktree and kicks off autonomous worker agent (alias for spawn_worktree_task)
    pub async fn spawn_task_in_worktree(&self, title: &str, prompt: &str) -> Result<SwarmTask, String> {
        self.spawn_worktree_task(title, prompt).await
    }

    /// Spawns an isolated parallel git worktree and kicks off autonomous worker agent
    pub async fn spawn_worktree_task(&self, title: &str, prompt: &str) -> Result<SwarmTask, String> {
        let task_id = format!("task-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let branch_name = format!("swarm/{}", task_id);
        let worktree_dir = self.workspace_root.join(".hgb").join("worktrees").join(&task_id);

        let active_count = {
            let tasks = self.tasks.lock().await;
            tasks
                .values()
                .filter(|t| matches!(t.status, SwarmTaskStatus::Running | SwarmTaskStatus::Testing | SwarmTaskStatus::Queued))
                .count()
        };
        if active_count >= 2 {
            return Err("Swarm concurrency limit reached (max 2 active worktrees on 8GB host). Wait for an active task to finish.".to_string());
        }

        // Verify HEAD exists before creating .hgb/worktrees/ (avoids orphan dirs on 0-commit repos)
        let mut head_cmd = tokio::process::Command::new("git");
        head_cmd
            .args(["rev-parse", "--verify", "HEAD"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .current_dir(&self.workspace_root)
            .kill_on_drop(true);
        let head_ok = tokio::time::timeout(std::time::Duration::from_secs(15), head_cmd.output())
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !head_ok {
            return Err("Not a valid git repository with an initial commit (HEAD missing).".to_string());
        }

        // Ensure parent directory exists
        if let Some(parent) = worktree_dir.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        // 1. Run real git worktree add command (bounded 30s timeout)
        let mut add_cmd = tokio::process::Command::new("git");
        add_cmd
            .arg("worktree")
            .arg("add")
            .arg("-b")
            .arg(&branch_name)
            .arg(&worktree_dir)
            .arg("HEAD")
            .env("GIT_TERMINAL_PROMPT", "0")
            .current_dir(&self.workspace_root)
            .kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(30), add_cmd.output())
            .await
            .map_err(|_| "git worktree add timed out after 30s".to_string())?
            .map_err(|e| format!("Failed to execute git worktree: {}", e))?;

        if !output.status.success() {
            let _ = std::fs::remove_dir_all(&worktree_dir);
            let err_msg = String::from_utf8_lossy(&output.stderr);
            return Err(format!("git worktree add failed: {}", err_msg));
        }

        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let task = SwarmTask {
            id: task_id.clone(),
            title: title.to_string(),
            branch: branch_name.clone(),
            worktree_path: worktree_dir.to_string_lossy().to_string(),
            status: SwarmTaskStatus::Running,
            prompt: prompt.to_string(),
            created_at: now,
            diff_summary: "+0 -0 (Initializing worktree)".to_string(),
            test_output: None,
        };

        {
            const MAX_RETAINED_TASKS: usize = 32;
            let mut tasks = self.tasks.lock().await;
            if tasks.len() >= MAX_RETAINED_TASKS {
                let oldest_finished = tasks
                    .iter()
                    .filter(|(_, t)| !matches!(t.status, SwarmTaskStatus::Running | SwarmTaskStatus::Testing | SwarmTaskStatus::Queued))
                    .min_by(|a, b| a.1.created_at.cmp(&b.1.created_at))
                    .map(|(k, _)| k.clone());
                if let Some(old_key) = oldest_finished {
                    tasks.remove(&old_key);
                }
            }
            tasks.insert(task_id.clone(), task.clone());
        }

        // 2. Spawn real asynchronous background task worker
        let tasks_ref = self.tasks.clone();
        let _build_sem_unused = self.build_sem.clone();
        let shared_target_dir = self.workspace_root.join(".hgb").join("swarm-target");
        let task_id_clone = task_id.clone();
        let worktree_dir_clone = worktree_dir.clone();
        let prompt_clone = prompt.to_string();

        tokio::spawn(async move {
            // Worker step 1: Execute test verification in isolated worktree
            {
                let mut map = tasks_ref.lock().await;
                if let Some(t) = map.get_mut(&task_id_clone) {
                    t.status = SwarmTaskStatus::Testing;
                }
            }

            let global_build_sem = crate::ide_agent_engine::heavy_build_semaphore();
            let apply_swarm_caps = |c: &mut tokio::process::Command| {
                if std::env::var("HGB_ALLOW_UNBOUNDED_THREADS").as_deref() != Ok("1") {
                    c.env("CARGO_BUILD_JOBS", "1")
                        .env("RAYON_NUM_THREADS", "1")
                        .env("OMP_NUM_THREADS", "1")
                        .env("RUST_TEST_THREADS", "1")
                        .env("MAKEFLAGS", "-j1")
                        .env("NODE_OPTIONS", "--max-old-space-size=512");
                }
                #[cfg(unix)]
                c.process_group(0);
            };
            let run_pgid_cmd = |mut cmd: tokio::process::Command, timeout_secs: u64| async move {
                cmd.stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true);
                let child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => return Err(e.to_string()),
                };
                let pid_opt = child.id();
                match tokio::time::timeout(
                    std::time::Duration::from_secs(timeout_secs),
                    child.wait_with_output(),
                )
                .await
                {
                    Ok(Ok(o)) => Ok(o),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => {
                        #[cfg(unix)]
                        if let Some(pid) = pid_opt {
                            if pid > 1 && pid != std::process::id() {
                                if let Ok(p) = libc::pid_t::try_from(pid) {
                                    // SAFETY: p > 1 guarantees -p < -1 (never -1 broadcast or 0 own pgid).
                                    unsafe {
                                        let _ = libc::kill(-p, libc::SIGKILL);
                                    }
                                }
                            }
                        }
                        Err(format!("timed out after {}s", timeout_secs))
                    }
                }
            };

            // Project-aware verification (single global build permit across ALL languages,
            // share target dir inside `.hgb/swarm-target`, force -j 1, PGID kill on timeout).
            let (status, test_out) = if worktree_dir_clone.join("Cargo.toml").exists() {
                let _build_permit = global_build_sem.acquire().await;
                let mut cmd = tokio::process::Command::new("cargo");
                cmd.arg("check")
                    .arg("-j")
                    .arg("1")
                    .arg("--target-dir")
                    .arg(&shared_target_dir)
                    .current_dir(&worktree_dir_clone);
                apply_swarm_caps(&mut cmd);
                match run_pgid_cmd(cmd, 120).await {
                    Ok(out) if out.status.success() => (
                        SwarmTaskStatus::Passed,
                        format!(
                            "Prompt: \"{}\"\nWorktree prepared for manual/agent edits.\n✔ cargo check (-j 1) passed cleanly in isolated worktree (no automatic code edits applied).",
                            prompt_clone
                        ),
                    ),
                    Ok(out) => {
                        let err = String::from_utf8_lossy(&out.stderr);
                        (
                            SwarmTaskStatus::Failed,
                            format!(
                                "Prompt: \"{}\"\ncargo check failed: {}",
                                prompt_clone,
                                err.trim().chars().take(4096).collect::<String>()
                            ),
                        )
                    }
                    Err(e) => (
                        SwarmTaskStatus::Failed,
                        format!("Prompt: \"{}\"\ncargo check error: {}", prompt_clone, e),
                    ),
                }
            } else if worktree_dir_clone.join("package.json").exists() {
                let _build_permit = global_build_sem.acquire().await;
                let mut cmd = tokio::process::Command::new("node");
                cmd.arg("--test").current_dir(&worktree_dir_clone);
                apply_swarm_caps(&mut cmd);
                match run_pgid_cmd(cmd, 60).await {
                    Ok(out) if out.status.success() => (
                        SwarmTaskStatus::Passed,
                        format!(
                            "Prompt: \"{}\"\nWorktree prepared for manual/agent edits.\n✔ node --test passed cleanly in isolated worktree (no automatic code edits applied).",
                            prompt_clone
                        ),
                    ),
                    Ok(out) => {
                        let err = String::from_utf8_lossy(&out.stderr);
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let detail = if err.trim().is_empty() { stdout.trim() } else { err.trim() };
                        (
                            SwarmTaskStatus::Failed,
                            format!(
                                "Prompt: \"{}\"\nnode --test failed: {}",
                                prompt_clone,
                                detail.chars().take(4096).collect::<String>()
                            ),
                        )
                    }
                    Err(e) => (
                        SwarmTaskStatus::Failed,
                        format!("Prompt: \"{}\"\nnode --test error: {}", prompt_clone, e),
                    ),
                }
            } else if worktree_dir_clone.join("pyproject.toml").exists()
                || worktree_dir_clone.join("pytest.ini").exists()
                || worktree_dir_clone.join("requirements.txt").exists()
            {
                let _build_permit = global_build_sem.acquire().await;
                let mut cmd = tokio::process::Command::new("python3");
                cmd.args(["-m", "compileall", "-q", "."])
                    .current_dir(&worktree_dir_clone);
                apply_swarm_caps(&mut cmd);
                match run_pgid_cmd(cmd, 60).await {
                    Ok(out) if out.status.success() => (
                        SwarmTaskStatus::Passed,
                        format!(
                            "Prompt: \"{}\"\nWorktree prepared for manual/agent edits.\n✔ python3 compileall passed cleanly in isolated worktree (no automatic code edits applied).",
                            prompt_clone
                        ),
                    ),
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let detail = [stderr.trim(), stdout.trim()]
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(" | ");
                        (
                            SwarmTaskStatus::Failed,
                            format!("Prompt: \"{}\"\npython3 compileall failed: {}", prompt_clone, detail),
                        )
                    }
                    Err(e) => (
                        SwarmTaskStatus::Failed,
                        format!("Prompt: \"{}\"\npython3 compileall error: {}", prompt_clone, e),
                    ),
                }
            } else {
                (
                    SwarmTaskStatus::Passed,
                    format!(
                        "Prompt: \"{}\"\nIsolated worktree created. No supported check manifest (Cargo.toml/package.json/pyproject.toml) detected — no automatic code edits applied.",
                        prompt_clone
                    ),
                )
            };

            // Worker step 2: Obtain real diff summary against HEAD (bounded 15s timeout)
            let mut diff_cmd = tokio::process::Command::new("git");
            diff_cmd
                .args(["diff", "--stat", "HEAD"])
                .env("GIT_TERMINAL_PROMPT", "0")
                .current_dir(&worktree_dir_clone)
                .kill_on_drop(true);
            let head_diff = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                diff_cmd.output(),
            )
            .await
            .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "git diff timed out")));

            let diff_candidate = match head_diff {
                Ok(out) if out.status.success() => {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                }
                _ => None,
            };

            let diff_candidate = match diff_candidate {
                Some(s) => Some(s),
                None => {
                    let stat_diff = tokio::process::Command::new("git")
                        .args(["diff", "--stat"])
                        .current_dir(&worktree_dir_clone)
                        .output()
                        .await;
                    match stat_diff {
                        Ok(out) if out.status.success() => {
                            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                            if s.is_empty() {
                                None
                            } else {
                                Some(s)
                            }
                        }
                        _ => None,
                    }
                }
            };

            let final_diff = match diff_candidate {
                Some(s) => s,
                None => {
                    let short_status = tokio::process::Command::new("git")
                        .args(["status", "--short"])
                        .current_dir(&worktree_dir_clone)
                        .output()
                        .await;
                    match short_status {
                        Ok(out) if out.status.success() => {
                            let stdout_str = String::from_utf8_lossy(&out.stdout);
                            let cleaned: String = stdout_str
                                .lines()
                                .map(|l| l.trim())
                                .filter(|l| {
                                    !l.is_empty()
                                        && !l.ends_with("target/")
                                        && !l.ends_with("Cargo.lock")
                                        && !l.contains(".hgb/")
                                })
                                .collect::<Vec<&str>>()
                                .join("\n");
                            if cleaned.is_empty() {
                                "Zero modifications".to_string()
                            } else {
                                cleaned
                            }
                        }
                        _ => "Zero modifications".to_string(),
                    }
                }
            };

            let mut map = tasks_ref.lock().await;
            if let Some(t) = map.get_mut(&task_id_clone) {
                t.status = status;
                t.prompt = prompt_clone;
                t.test_output = Some(test_out);
                t.diff_summary = final_diff;
            }
        });

        Ok(task)
    }

    /// Merges an isolated worktree branch back into current HEAD and removes worktree directory
    pub async fn merge_worktree_task(&self, task_id: &str) -> Result<String, String> {
        let _merge_guard = self.merge_lock.lock().await;
        let (branch, worktree_path, status) = {
            let tasks = self.tasks.lock().await;
            let t = tasks.get(task_id).ok_or_else(|| format!("Task {} not found", task_id))?;
            (t.branch.clone(), t.worktree_path.clone(), t.status.clone())
        };

        if status != SwarmTaskStatus::Passed {
            return Err(format!(
                "Cannot merge task {} in state {:?} (only 'passed' tasks can be merged)",
                task_id, status
            ));
        }

        let current_branch = tokio::process::Command::new("git")
            .args(["branch", "--show-current"])
            .current_dir(&self.workspace_root)
            .output()
            .await
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "HEAD".to_string());

        // 1. Merge branch into current HEAD FIRST so a failed/conflicted merge never destroys the worktree!
        let merge_out = tokio::process::Command::new("git")
            .arg("merge")
            .arg("--no-ff")
            .arg("-m")
            .arg(format!("Merge swarm task {}", task_id))
            .arg(&branch)
            .current_dir(&self.workspace_root)
            .output()
            .await
            .map_err(|e| format!("git merge failed: {}", e))?;

        if !merge_out.status.success() {
            let err = String::from_utf8_lossy(&merge_out.stderr);
            let out = String::from_utf8_lossy(&merge_out.stdout);
            // Abort partial merge so main workspace is never left in a conflicted state
            let _ = tokio::process::Command::new("git")
                .args(["merge", "--abort"])
                .current_dir(&self.workspace_root)
                .output()
                .await;
            let detail = [err.trim(), out.trim()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(format!(
                "Merge failed (worktree preserved at {}): {}",
                worktree_path, detail
            ));
        }

        // 2. Remove worktree only after merge succeeds
        let _ = tokio::process::Command::new("git")
            .arg("worktree")
            .arg("remove")
            .arg("--force")
            .arg(&worktree_path)
            .current_dir(&self.workspace_root)
            .output()
            .await;

        // 3. Delete worktree branch after successful merge
        let _ = tokio::process::Command::new("git")
            .arg("branch")
            .arg("-d")
            .arg(&branch)
            .current_dir(&self.workspace_root)
            .output()
            .await;

        {
            let mut tasks = self.tasks.lock().await;
            if let Some(t) = tasks.get_mut(task_id) {
                t.status = SwarmTaskStatus::Merged;
            }
        }

        Ok(format!("Successfully merged branch {} into {}", branch, current_branch))
    }

    /// Lists all active and completed swarm tasks
    pub async fn list_tasks(&self) -> Vec<SwarmTask> {
        let tasks = self.tasks.lock().await;
        tasks.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_worktree_swarm_task_tracking() {
        let manager = WorktreeSwarmManager::new(PathBuf::from("/tmp/test_workspace"));
        let tasks = manager.list_tasks().await;
        assert_eq!(tasks.len(), 0);

        // Insert task into state
        {
            let mut inner = manager.tasks.lock().await;
            inner.insert("task_1".to_string(), SwarmTask {
                id: "task_1".to_string(),
                title: "Refactor engine".to_string(),
                branch: "worker-feature".to_string(),
                worktree_path: "/tmp/worker-feature".to_string(),
                status: SwarmTaskStatus::Passed,
                prompt: "Refactor engine".to_string(),
                created_at: "2026-10-10T12:00:00Z".to_string(),
                diff_summary: "2 files changed, +10 -2".to_string(),
                test_output: Some("test result: ok".to_string()),
            });
        }

        let tasks2 = manager.list_tasks().await;
        assert_eq!(tasks2.len(), 1);
        assert_eq!(tasks2[0].branch, "worker-feature");
        assert_eq!(tasks2[0].status, SwarmTaskStatus::Passed);
        assert_eq!(tasks2[0].id, "task_1");
        assert_eq!(tasks2[0].prompt, "Refactor engine");
    }

    #[test]
    fn test_swarm_worktree_task_type_alias_and_prompt_field() {
        let task: SwarmWorktreeTask = SwarmTask {
            id: "task_alias_1".to_string(),
            title: "Test Task".to_string(),
            branch: "swarm/task_alias_1".to_string(),
            worktree_path: "/tmp/worktree_alias".to_string(),
            status: SwarmTaskStatus::Queued,
            prompt: "Fix memory leak in buffer".to_string(),
            created_at: "2026-11-25 12:00:00".to_string(),
            diff_summary: "Zero modifications".to_string(),
            test_output: Some("Prompt: \"Fix memory leak in buffer\"\n✔ cargo check passed cleanly in isolated worktree".to_string()),
        };

        assert_eq!(task.prompt, "Fix memory leak in buffer");
        assert_eq!(task.diff_summary, "Zero modifications");
        assert!(task.test_output.unwrap().contains("Fix memory leak in buffer"));
    }

    #[tokio::test]
    async fn test_merge_worktree_preserves_worktree_on_conflict() {
        let tmp = std::env::temp_dir().join(format!("hgb_swarm_conflict_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let run_git = |cwd: &std::path::Path, args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .status()
                .expect("git must succeed");
            assert!(status.success(), "git {:?} failed", args);
        };
        run_git(&tmp, &["init", "-q", "-b", "main"]);
        run_git(&tmp, &["config", "user.name", "Test"]);
        run_git(&tmp, &["config", "user.email", "t@local"]);
        std::fs::write(tmp.join("file.txt"), "base\n").unwrap();
        run_git(&tmp, &["add", "file.txt"]);
        run_git(&tmp, &["commit", "-q", "-m", "base"]);

        let mgr = WorktreeSwarmManager::new(tmp.clone());
        let task = mgr.spawn_worktree_task("Conflict test", "edit file").await.unwrap();
        let wt = PathBuf::from(&task.worktree_path);

        // Diverge both worktree and main on the same line
        std::fs::write(wt.join("file.txt"), "worker change\n").unwrap();
        run_git(&wt, &["commit", "-qa", "-m", "worker"]);
        std::fs::write(tmp.join("file.txt"), "main change\n").unwrap();
        run_git(&tmp, &["commit", "-qa", "-m", "main"]);

        let res = mgr.merge_worktree_task(&task.id).await;
        assert!(res.is_err(), "conflicted merge must return Err");
        assert!(wt.exists(), "worktree MUST be preserved when merge fails");

        let _ = std::process::Command::new("git").args(["merge", "--abort"]).current_dir(&tmp).status();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

