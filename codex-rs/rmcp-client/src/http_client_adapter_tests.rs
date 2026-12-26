use std::convert::Infallible;

use axum::Router;
use axum::body::Body;
use axum::http::Response;
use axum::routing::post;
use codex_exec_server::ReqwestHttpClient;
use pretty_assertions::assert_eq;
use serde_json::json;
use tokio::net::TcpListener;

use super::*;

const MAX_JSON_SIZE: usize = 256;
const MAX_ERROR_SIZE: usize = 16;

type PostResult = std::result::Result<
    StreamableHttpPostResponse,
    StreamableHttpError<StreamableHttpClientAdapterError>,
>;

/// Posts a `tools/call` to a server that answers with `chunks`, sent without a `Content-Length`.
async fn post_with_limits(
    status: u16,
    content_type: &'static str,
    chunks: impl Fn() -> BoxStream<'static, Bytes> + Clone + Send + Sync + 'static,
) -> PostResult {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let uri = format!("http://{}/mcp", listener.local_addr().expect("local addr"));
    let app = Router::new().route(
        "/mcp",
        post(move || {
            let body = Body::from_stream(chunks().map(Ok::<_, Infallible>));
            async move {
                Response::builder()
                    .status(status)
                    .header("content-type", content_type)
                    .body(body)
                    .expect("valid response")
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let message: ClientJsonRpcMessage = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "echo" },
    }))
    .expect("valid client message");
    let mut limits = StreamableHttpResponseLimits::default();
    limits.max_json_response_size = MAX_JSON_SIZE;
    limits.max_error_response_size = MAX_ERROR_SIZE;
    let result = StreamableHttpClientAdapter::new(
        Arc::new(ReqwestHttpClient),
        HeaderMap::new(),
        /*auth_provider*/ None,
    )
    .post_message_with_response_limits(
        uri.into(),
        message,
        /*session_id*/ None,
        /*auth_token*/ None,
        HashMap::new(),
        limits,
    )
    .await;
    server.abort();
    result
}

/// Pads `message` with whitespace to `size` bytes and splits it over several chunks.
fn padded_json(
    message: serde_json::Value,
    size: usize,
) -> impl Fn() -> BoxStream<'static, Bytes> + Clone {
    let mut body = message.to_string().into_bytes();
    assert!(body.len() <= size);
    body.resize(size, b' ');
    move || {
        let chunks: Vec<Bytes> = body.chunks(100).map(Bytes::copy_from_slice).collect();
        stream::iter(chunks).boxed()
    }
}

fn endless_whitespace() -> BoxStream<'static, Bytes> {
    stream::repeat(Bytes::from_static(&[b' '; 64])).boxed()
}

fn tool_result() -> serde_json::Value {
    json!({ "jsonrpc": "2.0", "id": 1, "result": { "content": [] } })
}

fn json_rpc_error() -> serde_json::Value {
    json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32600, "message": "bad" } })
}

#[tokio::test]
async fn accepts_json_response_at_the_limit() {
    let result = post_with_limits(
        200,
        JSON_MIME_TYPE,
        padded_json(tool_result(), MAX_JSON_SIZE),
    )
    .await;

    assert!(
        matches!(
            result,
            Ok(StreamableHttpPostResponse::Json(
                JsonRpcMessage::Response(_),
                None
            ))
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn rejects_json_response_one_byte_over_the_limit() {
    let result = post_with_limits(
        200,
        JSON_MIME_TYPE,
        padded_json(tool_result(), MAX_JSON_SIZE + 1),
    )
    .await;

    assert!(
        matches!(
            result,
            Err(StreamableHttpError::ResponseBodyTooLarge {
                max_size: MAX_JSON_SIZE
            })
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn rejects_endless_json_response() {
    let result = post_with_limits(200, JSON_MIME_TYPE, endless_whitespace).await;

    assert!(
        matches!(
            result,
            Err(StreamableHttpError::ResponseBodyTooLarge { .. })
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn returns_json_rpc_error_longer_than_the_diagnostic_limit() {
    let result = post_with_limits(
        400,
        JSON_MIME_TYPE,
        padded_json(json_rpc_error(), MAX_JSON_SIZE),
    )
    .await;

    assert!(
        matches!(
            result,
            Ok(StreamableHttpPostResponse::Json(
                JsonRpcMessage::Error(_),
                None
            ))
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn endless_error_response_keeps_its_status_and_a_bounded_prefix() {
    let result = post_with_limits(503, "text/plain", endless_whitespace).await;

    let Err(StreamableHttpError::UnexpectedServerResponse(message)) = result else {
        panic!("unexpected result: {result:?}");
    };
    assert_eq!(message, format!("HTTP 503: {}", " ".repeat(MAX_ERROR_SIZE)));
}

#[tokio::test]
async fn endless_response_of_unexpected_type_keeps_a_bounded_prefix() {
    let result = post_with_limits(200, "text/plain", endless_whitespace).await;

    let Err(StreamableHttpError::UnexpectedContentType(Some(message))) = result else {
        panic!("unexpected result: {result:?}");
    };
    assert_eq!(
        message,
        format!("text/plain; body: {}", " ".repeat(MAX_ERROR_SIZE))
    );
}

#[tokio::test]
async fn sends_nothing_without_a_token_when_one_is_required() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let uri: Arc<str> = format!("http://{}/mcp", listener.local_addr().expect("local addr")).into();
    let session_id: Arc<str> = "session".into();
    let adapter = StreamableHttpClientAdapter::new(
        Arc::new(ReqwestHttpClient),
        HeaderMap::new(),
        /*auth_provider*/ None,
    )
    .requiring_auth_token();
    let message: ClientJsonRpcMessage = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    }))
    .expect("valid client message");

    let post = adapter
        .post_message(
            uri.clone(),
            message,
            /*session_id*/ None,
            /*auth_token*/ None,
            HashMap::new(),
        )
        .await
        .map(|_| ());
    let get = adapter
        .get_stream(
            uri.clone(),
            Some(session_id.clone()),
            /*last_event_id*/ None,
            /*auth_token*/ None,
            HashMap::new(),
        )
        .await
        .map(|_| ());
    let delete = adapter
        .delete_session(uri, session_id, /*auth_token*/ None, HashMap::new())
        .await;

    for result in [post, get, delete] {
        assert!(
            matches!(
                result,
                Err(StreamableHttpError::Auth(AuthError::AuthorizationRequired))
            ),
            "unexpected result: {result:?}"
        );
    }
    let accepted = listener.into_std().expect("std listener").accept();
    assert_eq!(
        accepted.map(|_| ()).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock),
        "a request reached the server"
    );
}
