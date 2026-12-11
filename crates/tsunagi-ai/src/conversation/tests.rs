#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn legacy_route_notices_are_english_without_rewriting_conversation_content() {
    let content = "Модель заменена · 日本語 → Русский";
    let mut doc = empty("日本語のチャット");
    doc["conversation"]["history"] = json!({
        "currentId": "reply",
        "messages": {"reply": {
            "id": "reply", "role": "assistant", "content": content,
            "parentId": null, "routeNotice": content
        }}
    });
    let original = doc.clone();
    let page = project(&doc, 1, None, vec![]).unwrap();
    assert_eq!(
        page.messages[0].notice.as_deref(),
        Some("Model changed · 日本語 → Русский")
    );
    assert_eq!(page.messages[0].content, content);
    assert_eq!(doc, original);
    doc["conversation"]["history"]["messages"]["reply"]["routeNotice"] =
        json!("Custom notice · 日本語");
    assert_eq!(
        project(&doc, 1, None, vec![]).unwrap().messages[0]
            .notice
            .as_deref(),
        Some("Custom notice · 日本語")
    );
}
#[test]
fn pages_follow_the_active_branch_and_preserve_earlier_provider_labels() {
    let mut doc = empty("test");
    let history = &mut doc["conversation"]["history"];
    for i in 0_i32..55 {
        let id = i.to_string();
        history["messages"][&id] = json!({"id":id,"parentId":i.checked_sub(1_i32).filter(|n|*n>=0).map(|p|p.to_string()),"content":id,"role":"assistant","provider":"claude"});
    }
    history["messages"]["unused"] = json!({"role":"user","content":"other branch"});
    history["currentId"] = json!("54");
    let tail = project(&doc, 3, None, vec![]).unwrap();
    assert_eq!((tail.start, tail.total), (31, 55));
    assert_eq!(tail.messages[0].provider, "claude");
    let older = project(&doc, 3, Some(tail.start), vec![]).unwrap();
    assert_eq!(older.messages.last().unwrap().content, "30");
    doc["run"] = json!({"token":"54","drawing":true});
    assert!(project(&doc, 4, None, vec![]).unwrap().drawing);
    doc["run"]["codexActivity"] = json!("thinking");
    assert_eq!(
        project(&doc, 4, None, vec![]).unwrap().codex_activity,
        Some(CodexActivity::Thinking)
    );
    doc["run"]["codexActivity"] = json!("unknown");
    assert_eq!(project(&doc, 4, None, vec![]).unwrap().codex_activity, None);
    doc["conversation"]["history"]["messages"]["54"]["parentId"] = json!("54");
    assert!(project(&doc, 3, None, vec![]).is_err());
}

#[test]
fn queued_messages_share_the_same_page_limit_as_committed_messages() {
    let doc = empty("offline");
    let queued = || {
        (0..35)
            .map(|id| Message {
                id: id.to_string(),
                role: "user".into(),
                content: "queued".into(),
                provider: String::new(),
                model: String::new(),
                pending: true,
                notice: None,
                stats: None,
                error: None,
            })
            .collect()
    };
    let page = project(&doc, 0, None, queued()).unwrap();
    assert_eq!((page.total, page.start, page.messages.len()), (35, 11, 24));
    let older = project(&doc, 0, Some(page.start), queued()).unwrap();
    assert_eq!(older.messages.last().unwrap().id, "10");
}
