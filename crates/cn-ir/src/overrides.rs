use crate::clash::{import_mapping, parse_mapping, ImportError};
use crate::model::IrProfile;
use serde_yaml::{Mapping, Value};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::import_clash_yaml;

    #[test]
    fn session_precedence_does_not_mutate_subscription() {
        let source = "mixed-port: 9000\nrules: ['MATCH,DIRECT']";
        let user = Some(r#"{"mixed-port": 9001, "rules": ["MATCH,REJECT"]}"#);
        let session = Some(r#"{"mixed-port": 9002}"#);
        let effective = import_clash_with_overrides(source, user, session).unwrap();
        assert_eq!(effective.mixed_port, 9002);
        assert_eq!(effective.rules.len(), 1);
        assert_eq!(effective.rules[0].target, "REJECT");
        assert_eq!(
            import_clash_with_overrides(source, user, None)
                .unwrap()
                .mixed_port,
            9001
        );
        assert_eq!(import_clash_yaml(source).unwrap().rules[0].target, "DIRECT");
    }

    #[test]
    fn null_removes_a_key_and_empty_array_is_an_explicit_value() {
        let effective = import_clash_with_overrides(
            "mixed-port: 9999",
            Some(r#"{"mixed-port":null,"rules":[]}"#),
            None,
        )
        .unwrap();
        assert_eq!(effective.mixed_port, IrProfile::default().mixed_port);
        assert!(effective.rules.is_empty());
    }

    #[test]
    fn nested_patch_preserves_siblings_and_removes_only_specified_fields() {
        let mut base = serde_yaml::from_str("outer: {a: 1, b: 2, c: [1, 2]}").unwrap();
        let patch = serde_json::from_str(r#"{"outer":{"a":null,"c":[3]}}"#).unwrap();
        merge_object(&mut base, patch);
        assert_eq!(
            base,
            serde_yaml::from_str::<Mapping>("outer: {b: 2, c: [3]}").unwrap()
        );
    }

    #[test]
    fn invalid_patches_identify_layer_and_invalid_routes_are_rejected() {
        for patch in ["[]", "42", "null", "{"] {
            assert_eq!(
                import_clash_with_overrides("{}", None, Some(patch))
                    .unwrap_err()
                    .path,
                "session patch"
            );
        }
        assert_eq!(
            import_clash_with_overrides("{}", Some("{"), None)
                .unwrap_err()
                .path,
            "user patch"
        );
        assert_eq!(
            import_clash_with_overrides("{}", Some(r#"{"rules":["MATCH,missing"]}"#), None)
                .unwrap_err()
                .path,
            "rules[0]"
        );
    }
}

/// Applies JSON object merge patches in subscription → user → session order without editing the source.
pub fn import_clash_with_overrides(
    subscription: &str,
    user_patch: Option<&str>,
    session_patch: Option<&str>,
) -> Result<IrProfile, ImportError> {
    let mut effective = parse_mapping(subscription)?;
    for (layer, patch) in [("user patch", user_patch), ("session patch", session_patch)] {
        if let Some(json) = patch {
            let Ok(Value::Mapping(object)) = serde_json::from_str::<Value>(json) else {
                return Err(ImportError {
                    path: layer.into(),
                    reason: "expected a JSON object merge patch",
                });
            };
            merge_object(&mut effective, object);
        }
    }
    import_mapping(effective)
}

fn merge_object(target: &mut Mapping, patch: Mapping) {
    for (key, value) in patch {
        match value {
            Value::Null => {
                target.remove(&key);
            }
            Value::Mapping(nested) => {
                let mut object = match target.remove(&key) {
                    Some(Value::Mapping(existing)) => existing,
                    _ => Mapping::new(),
                };
                merge_object(&mut object, nested);
                target.insert(key, Value::Mapping(object));
            }
            replacement => {
                target.insert(key, replacement);
            }
        }
    }
}
