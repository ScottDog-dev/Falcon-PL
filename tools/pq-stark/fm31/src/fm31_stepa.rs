// FM-31 step A: does a D5 KoalaBear circuit leaf with a Keccak-f table aggregate via state transitions?
use std::time::Instant;
use p3_circuit::{CircuitBuilder, StateTransitionLayout, StatementExport};
use p3_circuit::ops::KECCAK_STATE_LIMBS;
use p3_circuit_prover::batch_stark_prover::{KeccakF1600AirBuilder, KeccakF1600Preprocessor, KeccakF1600Prover};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{BatchStarkProver, ConstraintProfile, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking};
use p3_field::PrimeCharacteristicRing;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_koala_bear::KoalaBear;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::builtin_config::{FriConfigV1, KoalaBearD5Poseidon2BinaryConfig, SuiteIdV1, koala_bear_d5_poseidon2_binary};
use p3_recursion::{BatchOnly, FriRecursionBackend, Poseidon2Config, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;
type Config = KoalaBearD5Poseidon2BinaryConfig;

fn env(k: &str, d: u32) -> u32 { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }

fn main() {
    let limits = ArtifactLimits::default();
    let desc = FriConfigV1::new(SuiteIdV1::KoalaBearD5Poseidon2BinaryFri, env("LB", 2), 0, 2, env("Q", 64), 0, env("POW", 20), 0, 0, 0, 0);
    let cfg = || koala_bear_d5_poseidon2_binary(&desc, &limits.verifier).expect("config");
    // leaf: state (a, b) -> (a', b') where a' = keccak limb0 of (a, b, 0...), b' = b + 1; count = 1
    let mut b = CircuitBuilder::<EF>::new();
    b.enable_keccak_f1600::<F>();
    let slots: Vec<_> = (0..5).map(|_| b.public_input()).collect();
    let zero = b.define_const(EF::ZERO);
    let mut st = vec![zero; KECCAK_STATE_LIMBS]; st[0] = slots[0]; st[1] = slots[1];
    if std::env::var("NOK").is_err() { let out = b.add_keccak_f1600(&st).unwrap(); b.connect(slots[2], out[0]); } else { let o = b.add(slots[0], slots[1]); b.connect(slots[2], o); }
    let one = b.define_const(EF::ONE);
    let b1 = b.add(slots[1], one); b.connect(slots[3], b1);
    match env("VAR", 0) { 0 => b.connect(slots[4], one), 1 => {}, _ => { let d = b.sub(slots[4], one); b.assert_zero(d); } }
    let schema = b.set_statement_exports::<F>(&slots.iter().map(|&s| StatementExport::Base(s)).collect::<Vec<_>>()).unwrap();
    let circuit = b.build().unwrap();
    let pre: Vec<Box<dyn NpoPreprocessor<F>>> = vec![Box::new(KeccakF1600Preprocessor), Box::new(StatementPreprocessor::new(schema.clone()))];
    let airb: Vec<Box<dyn NpoAirBuilder<Config, 5>>> = vec![Box::new(KeccakF1600AirBuilder::<5>), Box::new(StatementAirBuilder::<5>::new(schema.clone()))];
    let mut prover = BatchStarkProver::new(cfg()).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
    prover.register_table_prover(Box::new(KeccakF1600Prover::<5>));
    prover.register_table_prover(Box::new(StatementProver::<5>::new(schema)));
    let prepared = prover.prepare_circuit::<EF, 5>(&circuit, &pre, &airb, ConstraintProfile::Standard).expect("prepare");
    let kf = |a: u16, bb: u16| -> u16 { let mut s = [0u64; 25]; s[0] = a as u64 | ((bb as u64) << 16); p3_symmetric::Permutation::permute_mut(&p3_keccak::KeccakF, &mut s); (s[0] & 0xffff) as u16 };
    let nok = std::env::var("NOK").is_ok(); let kf2 = |a: u16, bb: u16| if nok { a + bb } else { kf(a, bb) }; let a0 = 7u16; let a1 = kf2(a0, 1); let a2 = kf2(a1, 2);
    let st1 = [a0 as u32, 1, a1 as u32, 2, 1]; let st2 = [a1 as u32, 2, a2 as u32, 3, 1];
    let prove = |s: [u32; 5]| { let mut r = circuit.runner(); r.set_public_inputs(&s.map(|v| EF::from(F::from_u32(v)))).unwrap(); let t = Instant::now(); let p = prepared.prove(&r.run().unwrap()).unwrap(); println!("leaf prove {:.2}s", t.elapsed().as_secs_f64()); p };
    let p1 = prove(st1); let p2 = prove(st2);
    let v = prepared.verifier();
    let s1 = st1.map(F::from_u32); let s2 = st2.map(F::from_u32);
    if let Err(e) = v.verify(&p1, &s1) { println!("leaf verify err {e:?}"); }
    let backend = FriRecursionBackend::<16, 8, _>::new_d5(Poseidon2Config::KOALA_BEAR_D1_W16);
    let owner = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 5>::new_state_transition(
        TrustedPreparedSource::BatchStark { verifier: v.clone(), proof: &p1, statement: &s1 },
        TrustedPreparedSource::BatchStark { verifier: v.clone(), proof: &p2, statement: &s2 },
        cfg(), backend, ProveNextLayerParams::default(), StateTransitionLayout::base(2, 4).unwrap()).expect("agg owner");
    let t = Instant::now();
    let root = owner.prove(TrustedPreparedInput::BatchStark { proof: &p1, statement: &s1 }, TrustedPreparedInput::BatchStark { proof: &p2, statement: &s2 }).expect("agg prove");
    println!("agg prove {:.2}s", t.elapsed().as_secs_f64());
    let exp = [a0 as u32, 1, a2 as u32, 3, 2].map(F::from_u32);
    owner.verifier().verify(&root.0, &exp).expect("root verify");
    println!("STEP-A OK");
}
