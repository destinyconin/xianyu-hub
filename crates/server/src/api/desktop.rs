//! 桌面本地版环境检测、一键下载安装、打开本地数据目录与安全退出接口。

use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::error::ApiError;
use crate::api::state::AppState;

/// `GET /api/v1/desktop/env`：检测本机运行环境（核心数据库、中心服务器、浏览器、Python、扫码组件、Playwright）。
pub async fn get_env(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.desktop_env.as_ref() else {
        return Err(ApiError::BadRequest("当前服务端未运行在桌面本地版模式".into()));
    };
    let report = mgr.inspect_env().await;
    let tasks = mgr.list_tasks();
    Ok(Json(json!({
        "env": report,
        "tasks": tasks,
    })))
}

#[derive(Deserialize)]
pub struct InstallEnvRequest {
    /// all | python | sidecar_deps | playwright | browser | start_sidecar
    pub target: String,
}

/// `POST /api/v1/desktop/env/install`：启动一键下载安装任务（后台执行并实时上报日志）。
pub async fn install_env(
    State(state): State<AppState>,
    Json(req): Json<InstallEnvRequest>,
) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.desktop_env.as_ref() else {
        return Err(ApiError::BadRequest("当前服务端未运行在桌面本地版模式".into()));
    };
    let task = mgr.start_install_task(&req.target)?;
    Ok(Json(json!({ "task": task })))
}

/// `GET /api/v1/desktop/env/tasks/{id}`：查询一键安装任务的进度与实时日志。
pub async fn get_install_task(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.desktop_env.as_ref() else {
        return Err(ApiError::BadRequest("当前服务端未运行在桌面本地版模式".into()));
    };
    let task = mgr
        .get_task(&task_id)
        .ok_or_else(|| ApiError::NotFound(format!("安装任务 {task_id} 不存在")))?;
    Ok(Json(json!({ "task": task })))
}

/// `POST /api/v1/desktop/open-data-dir`：在文件资源管理器中打开本机数据存储目录。
pub async fn open_data_dir(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.desktop_env.as_ref() else {
        return Err(ApiError::BadRequest("当前服务端未运行在桌面本地版模式".into()));
    };
    mgr.open_data_dir()?;
    Ok(Json(json!({
        "opened": true,
        "data_dir": mgr.paths.data_dir.display().to_string(),
    })))
}

/// `POST /api/v1/desktop/shutdown`：优雅退出本地桌面后台服务与内置 Sidecar。
pub async fn shutdown_desktop(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.desktop_env.as_ref() else {
        return Err(ApiError::BadRequest("当前服务端未运行在桌面本地版模式".into()));
    };
    let mgr_clone = mgr.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        mgr_clone.request_shutdown();
    });
    Ok(Json(json!({ "shutting_down": true })))
}
