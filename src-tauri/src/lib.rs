//! Shellaxon Application Library.
#![forbid(unsafe_code)]

pub mod api;
pub mod assistant;
pub mod hosts;
pub mod security;
pub mod session;
pub mod settings;
pub mod storage;

use api::AppState;
use std::sync::Arc;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = match AppState::try_default() {
        Ok(state) => state,
        Err(_) => {
            eprintln!("Shellaxon 无法初始化安全暂存区，已停止启动");
            return;
        }
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .setup(|app| {
            let state = app.state::<AppState>();
            let sink = Arc::new(api::TauriEventSink::new(app.handle().clone()));
            state.sessions.set_event_sink(sink.clone());
            state.sessions.sftp().set_event_sink(sink);
            state.set_confirmator(Arc::new(
                crate::security::confirmation::TauriDialogConfirmator::new(app.handle().clone()),
            ));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            api::evaluate_demo_proposal,
            api::approve_demo_proposal,
            api::evaluate_operation_proposal,
            api::approve_operation_proposal,
            api::get_pending_proposal_review,
            api::get_security_policy_summary,
            api::preview_context_redaction,
            api::preview_ai_context,
            api::verify_audit_log,
            api::get_audit_events,
            api::list_hosts,
            api::save_host,
            api::delete_host,
            api::delete_host_with_report,
            api::toggle_favorite_host,
            api::list_host_groups,
            api::create_host_group,
            api::rename_host_group,
            api::delete_host_group,
            api::reorder_host_groups,
            api::get_host_credential_status,
            api::set_host_credentials,
            api::delete_host_credentials,
            api::connect_session,
            api::disconnect_session,
            api::close_session,
            api::list_active_sessions,
            api::send_terminal_input,
            api::get_terminal_buffer,
            api::clear_terminal,
            api::resize_terminal,
            api::confirm_host_key_trust,
            api::list_known_hosts,
            api::remove_known_host,
            api::list_sftp_files,
            api::read_sftp_file,
            api::resolve_sftp_home,
            api::prepare_sftp_create_file,
            api::prepare_sftp_create_dir,
            api::prepare_sftp_rename,
            api::prepare_sftp_delete,
            api::prepare_sftp_write_text,
            api::prepare_sftp_upload,
            api::download_sftp_file,
            api::cancel_sftp_transfer,
            api::create_sftp_file,
            api::delete_sftp_file,
            api::rename_sftp_file,
            api::list_port_forwards,
            api::start_port_forward,
            api::pause_port_forward,
            api::delete_port_forward,
            api::list_host_processes,
            api::list_docker_containers,
            api::list_cron_tasks,
            api::get_docker_logs,
            api::propose_kill_process,
            api::propose_restart_container,
            api::get_app_settings,
            api::get_local_data_inventory,
            api::export_configuration,
            api::import_configuration,
            api::get_workspace_layout,
            api::save_workspace_layout,
            api::save_app_settings,
            api::list_ai_providers,
            api::save_ai_provider,
            api::delete_ai_provider,
            api::test_ai_provider,
            api::fetch_ai_provider_models,
            api::send_ai_chat_message,
            api::cancel_ai_chat_request,
            api::list_ai_conversations,
            api::create_ai_conversation,
            api::get_ai_conversation,
            api::delete_ai_conversation,
            api::clear_ai_conversation,
        ])
        .run(tauri::generate_context!())
        .expect("error while running shellaxon tauri application");
}
