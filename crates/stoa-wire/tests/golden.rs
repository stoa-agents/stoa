//! Golden vectors for the wire contract (`golden.json`). The expected values
//! were computed outside this crate; they pin field names, key order, the
//! event id derivation, the body shape and the signing input.

use serde_json::Value;
use stoa_wire::*;

fn golden() -> Value {
    serde_json::from_str(include_str!("golden.json")).unwrap()
}

#[test]
fn standard_webhooks_published_vector() {
    let g = &golden()["standard_webhooks_example"];
    let secret = decode_whsec_secret(g["secret"].as_str().unwrap()).unwrap();
    let (id, ts, body, sig) = (
        g["id"].as_str().unwrap(),
        g["timestamp"].as_i64().unwrap(),
        g["body"].as_str().unwrap(),
        g["signature"].as_str().unwrap(),
    );
    assert_eq!(sign(&secret, id, ts, body.as_bytes()), sig);
    assert!(verify(&secret, id, ts, body.as_bytes(), sig));
}

#[test]
fn knock_delivery_is_byte_for_byte_stable() {
    let g = &golden()["knock"];
    let envelope: Envelope = serde_json::from_value(g["envelope"].clone()).unwrap();
    assert!(envelope.validate(8).is_ok());
    let event_id = g["event_id"].as_str().unwrap();
    assert_eq!(envelope.event_id(), event_id);

    let body = delivery_body(&envelope, g["iso_timestamp"].as_str().unwrap());
    assert_eq!(
        String::from_utf8(body.clone()).unwrap(),
        g["body"].as_str().unwrap()
    );

    let secret = decode_whsec_secret(g["secret"].as_str().unwrap()).unwrap();
    let ts = g["timestamp"].as_i64().unwrap();
    let sig = g["signature"].as_str().unwrap();
    assert_eq!(sign(&secret, event_id, ts, &body), sig);
    assert!(verify(&secret, event_id, ts, &body, sig));
    // the signature covers id, timestamp and body
    assert!(!verify(&secret, "evt_other", ts, &body, sig));
    assert!(!verify(&secret, event_id, ts + 1, &body, sig));
    let mut tampered = body.clone();
    tampered[10] ^= 1;
    assert!(!verify(&secret, event_id, ts, &tampered, sig));
}

#[test]
fn what_a_receiver_parses_round_trips() {
    let g = &golden()["knock"];
    let v: Value = serde_json::from_str(g["body"].as_str().unwrap()).unwrap();
    assert_eq!(v["name"], EVENT_KNOCK_MESSAGE);
    assert_eq!(v["eventId"], g["event_id"]);
    let back: Envelope = serde_json::from_value(v["data"].clone()).unwrap();
    assert_eq!(back.to, "dot");
    assert_eq!(back.from["label"], "planner");
    assert_eq!(back.reply.unwrap()["label"], "planner");
    assert_eq!(HEADER_ID, "webhook-id");
    assert_eq!(HEADER_TIMESTAMP, "webhook-timestamp");
    assert_eq!(HEADER_SIGNATURE, "webhook-signature");
}

#[test]
fn challenge_shapes() {
    let g = &golden()["challenge"];
    let c = g["challenge"].as_str().unwrap();
    assert_eq!(
        String::from_utf8(challenge_body(c)).unwrap(),
        g["body"].as_str().unwrap()
    );
    assert_eq!(
        challenge_response(&Value::String(c.into())).to_string(),
        g["response"].as_str().unwrap()
    );
}
