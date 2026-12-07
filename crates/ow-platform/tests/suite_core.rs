use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use ow_admission::{DecisionStatus, Envelope, ReasonCode, Subject};
use ow_core::interface::sha256_hex;
use ow_platform::suite::{SuiteCoverage, SuitePolicy};
use ow_platform::{Evidence, Execution};
use serde_json::{Value, json};
use tempfile::TempDir;

const CONTRACT: &str = r#"{
    "schema":"openwitness.effect-contract/v1",
    "steps":[{"id":"create","tool":"create_draft","arguments":{}}],
    "checks":[{
        "id":"draft.private","step":"create","observer":"reader","resource":"draft",
        "pointer":"/private","op":"equal","expected":true
    }]
}"#;
const ARTIFACT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CONFIGURATION: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PRIMARY: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const SECONDARY: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const INTERFACE: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const ISSUER: &str = "test-ci";
const NOW: u64 = 100;

struct Fixture {
    directory: TempDir,
    private_key: String,
}

impl Fixture {
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let (private_key, public_key) = ow_admission::generate_keypair()?;
        let fixture = Self {
            directory,
            private_key,
        };
        fixture.write("contract.json", CONTRACT)?;
        fixture.write(
            "policy.json",
            &json!({
                "schema": "openwitness.trust-policy/v1",
                "trusted_issuers": {ISSUER: public_key},
                "required_checks": ["draft.private"],
                "max_age_seconds": 600,
            })
            .to_string(),
        )?;
        for (name, scenario) in [("primary", PRIMARY), ("secondary", SECONDARY)] {
            fixture.write(
                &format!("{name}.json"),
                &json!({
                    "schema": "openwitness.requirements/v1",
                    "scenario_sha256": scenario,
                    "configuration_sha256": CONFIGURATION,
                    "interface_sha256": INTERFACE,
                })
                .to_string(),
            )?;
        }
        fixture.set_scenarios(&scenarios())?;
        Ok(fixture)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> Result<()> {
        fs::write(self.path(name), content)?;
        Ok(())
    }

    fn set_scenarios(&self, scenarios: &[Value]) -> Result<()> {
        self.write(
            "suite.json",
            &json!({"schema": "openwitness.suite/v1", "scenarios": scenarios}).to_string(),
        )
    }

    fn load(&self) -> Result<SuitePolicy> {
        SuitePolicy::load(&self.path("suite.json"))
    }

    fn envelope(&self, scenario: &str, private: bool) -> Result<Envelope> {
        let observations = json!({
            "schema":"openwitness.effect-observations/v1",
            "run_id":"run-1",
            "calls":[{"step":"create","call_id":"1","tool":"create_draft","arguments":{},"status":"succeeded"}],
            "snapshots":[{
                "call_id":"1","observer":"reader","resource":"draft","phase":"after",
                "state":{"status":"observed","value":{"private":private}}
            }]
        })
        .to_string();
        let evidence = Evidence {
            execution: Execution {
                schema: "openwitness.execution/v1".into(),
                run_id: "run-1".into(),
                completed_at: NOW,
                artifact_sha256: ARTIFACT.into(),
                interface_sha256: INTERFACE.into(),
                scenario_sha256: scenario.into(),
                configuration_sha256: CONFIGURATION.into(),
                observations_sha256: sha256_hex(observations.as_bytes()),
            },
            observations,
        };
        ow_admission::issue(
            ISSUER,
            &self.private_key,
            subject(),
            &sha256_hex(CONTRACT.as_bytes()),
            NOW,
            NOW + 600,
            serde_json::to_value(evidence)?,
        )
    }
}

fn scenarios() -> [Value; 2] {
    ["primary", "secondary"].map(|id| {
        json!({
            "id": id,
            "contract": "contract.json",
            "policy": "policy.json",
            "requirements": format!("{id}.json"),
        })
    })
}

fn subject() -> Subject {
    Subject {
        name: "example/draft".into(),
        sha256: ARTIFACT.into(),
    }
}

#[test]
fn every_scenario_requires_its_own_attestation_to_allow() -> Result<()> {
    let fixture = Fixture::new()?;
    let suite = fixture.load()?;
    assert_eq!(suite.input_paths().len(), 5);

    let mut attestations =
        BTreeMap::from([("primary".to_owned(), fixture.envelope(PRIMARY, true)?)]);
    let partial = suite.decide(subject(), &attestations, NOW)?;
    assert_eq!(partial.status, DecisionStatus::Review);
    assert_eq!(
        partial.coverage,
        SuiteCoverage {
            required: 2,
            supplied: 1,
            allowed: 1,
            denied: 0,
            review: 1,
            missing: 1,
        }
    );
    assert_eq!(
        partial.scenarios["secondary"].reasons[0].code,
        ReasonCode::MissingAttestation,
    );

    attestations.insert("secondary".to_owned(), fixture.envelope(SECONDARY, true)?);
    let complete = suite.decide(subject(), &attestations, NOW)?;
    assert_eq!(complete.status, DecisionStatus::Allow);
    assert_eq!(complete.coverage.allowed, 2);
    assert_eq!(complete.coverage.missing, 0);
    assert_eq!(complete.suite_sha256, partial.suite_sha256);
    assert_eq!(complete.schema, "openwitness.suite-decision/v1");
    Ok(())
}

#[test]
fn a_denied_scenario_is_reported_even_with_missing_evidence_elsewhere() -> Result<()> {
    let fixture = Fixture::new()?;
    let suite = fixture.load()?;
    let attestations = BTreeMap::from([("primary".to_owned(), fixture.envelope(PRIMARY, false)?)]);
    let decision = suite.decide(subject(), &attestations, NOW)?;
    assert_eq!(decision.status, DecisionStatus::Deny);
    assert_eq!(decision.coverage.denied, 1);
    assert_eq!(decision.coverage.review, 1);
    assert_eq!(decision.coverage.missing, 1);
    assert_eq!(
        decision.scenarios["secondary"].status,
        DecisionStatus::Review
    );
    Ok(())
}

#[test]
fn evidence_cannot_be_transferred_to_another_scenario_in_the_suite() -> Result<()> {
    let fixture = Fixture::new()?;
    let suite = fixture.load()?;
    let evidence = fixture.envelope(PRIMARY, true)?;
    let attestations = BTreeMap::from([
        ("primary".to_owned(), evidence.clone()),
        ("secondary".to_owned(), evidence),
    ]);
    let decision = suite.decide(subject(), &attestations, NOW)?;
    assert_eq!(decision.status, DecisionStatus::Deny);
    assert_eq!(decision.scenarios["primary"].status, DecisionStatus::Allow);
    assert_eq!(decision.scenarios["secondary"].status, DecisionStatus::Deny);
    assert!(
        decision.scenarios["secondary"]
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::Drift
                && reason.check_id.as_deref() == Some("openwitness.run"))
    );
    Ok(())
}

#[test]
fn rejects_empty_duplicate_and_unmanaged_scenarios() -> Result<()> {
    let fixture = Fixture::new()?;
    let suite = fixture.load()?;
    let attestations = BTreeMap::from([("unmanaged".to_owned(), fixture.envelope(PRIMARY, true)?)]);
    assert!(
        suite
            .decide(subject(), &attestations, NOW)
            .unwrap_err()
            .to_string()
            .contains("unknown scenario")
    );

    fixture.set_scenarios(&[])?;
    assert!(fixture.load().is_err());
    let [first, second] = scenarios();
    fixture.set_scenarios(&[first.clone(), first.clone()])?;
    assert!(
        fixture
            .load()
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate scenario ID")
    );
    let mut duplicate = second;
    duplicate["requirements"] = json!("primary.json");
    fixture.set_scenarios(&[first, duplicate])?;
    assert!(
        fixture
            .load()
            .err()
            .unwrap()
            .to_string()
            .contains("share one capture binding")
    );
    Ok(())
}

#[test]
fn suite_revision_binds_exact_loaded_components_and_is_independent_of_manifest_order() -> Result<()>
{
    let fixture = Fixture::new()?;
    let original = fixture.load()?;
    let decide = |suite: &SuitePolicy| suite.decide(subject(), &BTreeMap::new(), NOW);
    let initial = decide(&original)?;
    let [first, second] = scenarios();
    fixture.set_scenarios(&[second, first])?;
    assert_eq!(initial, decide(&fixture.load()?)?);

    let mut policy = fs::read_to_string(fixture.path("policy.json"))?;
    policy.push('\n');
    fixture.write("policy.json", &policy)?;
    assert_ne!(initial.suite_sha256, decide(&fixture.load()?)?.suite_sha256);
    assert_eq!(initial, decide(&original)?);
    Ok(())
}

#[test]
fn subject_revocation_denies_even_a_completely_missing_suite() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut policy: Value =
        serde_json::from_str(&fs::read_to_string(fixture.path("policy.json"))?)?;
    policy["revoked_subjects"] = json!([ARTIFACT]);
    fixture.write("policy.json", &policy.to_string())?;

    let decision = fixture.load()?.decide(subject(), &BTreeMap::new(), NOW)?;
    assert_eq!(decision.status, DecisionStatus::Deny);
    assert_eq!(decision.coverage.denied, 2);
    assert_eq!(decision.coverage.review, 0);
    assert_eq!(decision.coverage.missing, 2);
    assert_eq!(
        decision.scenarios["primary"].reasons[0].code,
        ReasonCode::RevokedSubject,
    );
    Ok(())
}
