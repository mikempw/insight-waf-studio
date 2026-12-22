//! Offline standalone LTM rehearsal only. No commands, credentials, transport or
//! authorization. The caller supplies a previously verified, ordered journal of
//! distinct full-state hashes, one for each recoverable prefix including zero.
//! A matching trace says nothing about the authenticity of its observations.

pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Confirmed,
    Failed,
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Full, settled configuration read while the exclusive lock is held.
    /// An unobserved or still in-flight operation cannot produce this event.
    Settled(Digest),
    Forward(Reply),
    Service(bool),
    /// One inverse, identified by the one-based prefix it should undo.
    Inverse(usize, Reply),
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    InvalidJournal,
    BaselineDrift,
    UnhealthyBaseline,
    /// Includes missing, out-of-order, uncertain and extra observations.
    Investigate,
    UnexpectedState,
    RecoveryFailure,
    /// Recovery succeeded but the forward change or its probes failed.
    RecoveredFailure,
    /// Successful simulated apply, probes, inverse, readback and service checks.
    Rehearsed,
}

/// Scope binds the target, build, provisioning, journal, proposal and probes.
/// Every observation must come from the same rehearsal session in order.
#[derive(Clone, Copy)]
pub struct Observation {
    pub scope: Digest,
    pub sequence: usize,
    pub event: Event,
}

pub fn replay(scope: Digest, prefixes: &[Digest], trace: &[Observation]) -> Outcome {
    use Event::*;
    use Outcome::*;
    if scope == [0; 32]
        || !(2..=51).contains(&prefixes.len())
        || prefixes
            .iter()
            .enumerate()
            .any(|(i, hash)| *hash == [0; 32] || prefixes[..i].contains(hash))
    {
        return InvalidJournal;
    }
    let mut stream = trace.iter().enumerate().map(|(i, o)| {
        if o.scope == scope && o.sequence == i {
            o.event
        } else {
            Uncertain
        }
    });
    match stream.next() {
        Some(Service(true)) => (),
        Some(Service(false)) => return UnhealthyBaseline,
        _ => return Investigate,
    }
    match stream.next() {
        Some(Settled(h)) if h == prefixes[0] => (),
        Some(Settled(_)) => return BaselineDrift,
        _ => return Investigate,
    }
    let Some(Forward(reply)) = stream.next() else {
        return Investigate;
    };
    let Some(Settled(post)) = stream.next() else {
        return Investigate;
    };
    let Some(count) = prefixes.iter().position(|h| *h == post) else {
        return UnexpectedState;
    };
    // Even an acknowledged transaction can leave only a prefix. Never
    // re-submit a lost request or undo more than settled readback establishes.
    let mut failed = reply != Reply::Confirmed || count != prefixes.len() - 1;
    if !failed {
        let Some(Service(healthy)) = stream.next() else {
            return Investigate;
        };
        failed = !healthy;
    }
    for i in (1..=count).rev() {
        match stream.next() {
            Some(Settled(h)) if h == prefixes[i] => (),
            Some(Settled(_)) => return UnexpectedState,
            _ => return Investigate,
        }
        match stream.next() {
            Some(Inverse(index, Reply::Confirmed)) if index == i => (),
            Some(Inverse(..)) => return RecoveryFailure,
            _ => return Investigate,
        }
        match stream.next() {
            Some(Settled(h)) if h == prefixes[i - 1] => (),
            Some(Settled(_)) => return RecoveryFailure,
            _ => return Investigate,
        }
    }
    match stream.next() {
        Some(Service(true)) => (),
        Some(Service(false)) => return RecoveryFailure,
        _ => return Investigate,
    }
    match stream.next() {
        Some(Settled(h)) if h == prefixes[0] => (),
        Some(Settled(_)) => return RecoveryFailure,
        _ => return Investigate,
    }
    if stream.next().is_some() {
        Investigate
    } else if failed {
        RecoveredFailure
    } else {
        Rehearsed
    }
}

#[cfg(test)]
mod tests {
    use super::{Event::*, Outcome::*, Reply::*, *};

    const SCOPE: Digest = [77; 32];
    const STATES: [Digest; 3] = [[1; 32], [2; 32], [3; 32]];

    fn history(states: &[Digest], count: usize, reply: Reply, healthy: bool) -> Vec<Observation> {
        let mut events = vec![
            Service(true),
            Settled(states[0]),
            Forward(reply),
            Settled(states[count]),
        ];
        if reply == Confirmed && count == states.len() - 1 {
            events.push(Service(healthy));
        }
        for i in (1..=count).rev() {
            events.extend([
                Settled(states[i]),
                Inverse(i, Confirmed),
                Settled(states[i - 1]),
            ]);
        }
        events.extend([Service(true), Settled(states[0])]);
        events
            .into_iter()
            .enumerate()
            .map(|(sequence, event)| Observation {
                scope: SCOPE,
                sequence,
                event,
            })
            .collect()
    }

    #[test]
    fn all_prefixes_recover_without_credit_for_failed_changes() {
        let states: Vec<_> = (1..=51).map(|i| [i; 32]).collect();
        for count in 0..=50 {
            for reply in [Lost, Failed, Confirmed] {
                let trace = history(&states, count, reply, true);
                let expected = if reply == Confirmed && count == 50 {
                    Rehearsed
                } else {
                    RecoveredFailure
                };
                assert_eq!(replay(SCOPE, &states, &trace), expected);
            }
        }
        assert_eq!(
            replay(SCOPE, &STATES, &history(&STATES, 2, Confirmed, false)),
            RecoveredFailure
        );
    }

    #[test]
    fn cannot_approve_truncated_uncertain_foreign_or_reordered_observations() {
        let trace = history(&STATES, 2, Confirmed, true);
        for i in 0..trace.len() {
            assert_eq!(replay(SCOPE, &STATES, &trace[..i]), Investigate);
            let mut altered = trace.clone();
            altered[i].scope = [99; 32];
            assert_eq!(replay(SCOPE, &STATES, &altered), Investigate);
            altered[i] = Observation {
                sequence: i + 1,
                ..trace[i]
            };
            assert_eq!(replay(SCOPE, &STATES, &altered), Investigate);
            altered[i] = Observation {
                event: Uncertain,
                ..trace[i]
            };
            assert_eq!(replay(SCOPE, &STATES, &altered), Investigate);
        }
        assert_eq!(
            replay(SCOPE, &STATES, &[trace.clone(), trace].concat()),
            Investigate
        );
    }

    #[test]
    fn drift_probes_and_inverse_failures_stop_the_trace() {
        for (i, event, expected) in [
            (0, Service(false), UnhealthyBaseline),
            (1, Settled([8; 32]), BaselineDrift),
            (3, Settled([8; 32]), UnexpectedState),
            (5, Settled([8; 32]), UnexpectedState),
            (6, Inverse(1, Confirmed), RecoveryFailure),
            (6, Inverse(2, Lost), RecoveryFailure),
            (6, Inverse(2, Failed), RecoveryFailure),
            (7, Settled(STATES[0]), RecoveryFailure),
            (11, Service(false), RecoveryFailure),
            (12, Settled([8; 32]), RecoveryFailure),
        ] {
            let mut trace = history(&STATES, 2, Confirmed, true);
            trace[i].event = event;
            assert_eq!(replay(SCOPE, &STATES, &trace), expected);
        }
    }

    #[test]
    fn ambiguous_or_unbound_journals_are_invalid() {
        for states in [
            &STATES[..1],
            &[[0; 32], [1; 32]],
            &[[1; 32], [2; 32], [1; 32]],
            &[[1; 32]; 52],
        ] {
            assert_eq!(replay(SCOPE, states, &[]), InvalidJournal);
        }
        assert_eq!(replay([0; 32], &STATES, &[]), InvalidJournal);
    }
}
