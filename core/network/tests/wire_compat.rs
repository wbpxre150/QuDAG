//! Wire-compatibility tests pinning the bytes produced by the CURRENT
//! (pre dalek 2.x→3.x bump) code, so the bump can be proven byte-compatible.
//!
//! - `test_dark_record_wire_compat_vector`: a committed `.dark` DHT record
//!   fixture (`0x01` prefix + bincode `DarkDomainRecord`, exactly the value
//!   `DarkResolver::register_domain` puts into the DHT) must deserialize,
//!   verify its ML-DSA signature through the public `verify_signature` path
//!   (the same call the record validator makes), and re-serialize to exactly
//!   the same bytes.
//! - `test_x25519_rfc7748_kat`: the RFC 7748 §6.1 Alice/Bob known-answer
//!   vectors through `x25519_dalek`, the same primitive `shadow_address.rs`
//!   uses for ephemeral stealth keys.
//! - `test_ed25519_rfc8032_kat`: the RFC 8032 §7.1 TEST 1–3 known-answer
//!   vectors through `ed25519_dalek`, the first real ed25519 KAT coverage in
//!   the workspace (the only other compiled dalek use is wasm32-gated).

use std::collections::HashMap;

use ed25519_dalek::{Signer, SigningKey, Verifier};
use qudag_crypto::ml_dsa::MlDsaKeyPair;
use qudag_network::dark_resolver::DarkDomainRecord;
use qudag_network::dht_validation::DARK_DOMAIN_RECORD_PREFIX;
use qudag_network::types::{NetworkAddress, PeerId};
use x25519_dalek::rand_core::{Infallible, TryCryptoRng, TryRng};
use x25519_dalek::{EphemeralSecret, PublicKey};

// ---------------------------------------------------------------------------
// `.dark` DarkDomainRecord wire-compat fixture
// ---------------------------------------------------------------------------

/// Committed pre-bump fixture: `vec![0x01] ++ bincode(&record)`.
///
/// Generated ONCE by the ignored `dump_dark_record_fixture` test on the
/// pre-bump code. The committed bytes must NEVER be regenerated: this file
/// exists to prove the dalek 2.x→3.x bump changes no wire bytes.
///
/// What this fixture does and does NOT pin: `DarkDomainRecord` contains no
/// dalek-derived type (only `String`/`Vec<u8>`/`u32`/`u64`/`PeerId`/
/// `NetworkAddress`/`HashMap`), so these bytes are BUMP-INVARIANT by
/// construction. The fixture pins the record ENVELOPE — the bincode layout,
/// the `0x01` prefix, and the ML-DSA signature self-consistency — NOT the
/// ed25519/x25519 crypto. The RFC 7748 and RFC 8032 KATs are the bump
/// evidence.
const FIXTURE_HEX: &str = "011000000000000000776972652d636f6d7061742e6461726ba007000000000000f98ac93cffecd80920fca8bad1cf1ffb3645a8a156b6c150a20eb12a4760c6ca3d51e0fc724a9fb19d7c53f83602a1d483e13182ba6e6058ab33d00986366ffb0ec2dbe484009c561f0f5f7ec017df17af44e7a68206a336ca676dd51547e38ef898dd382d979c0186d334ce2e5f2233eeeee4264e44b75afb9e29631689c78733f890f8d4849f9af6fc8f5d96bd1cc0b49587d766e62c5254938e37d1fda3927bb090697b83f36b71d97dffa4ef8c92baac17a4e963db3372af5ea14fae35ac0ceea8cd288d401ca91383e8f2313be51dc29ed4e40c2d34d002da2eb9cd84f7ceed49a405bf2f3bd527f998013395b25e6b0098eacfadbef3caabc48df5b5ff4a8fe18f24fcc3cb0948cbab9c81c53592bdd046bb4a6eb4193f3efa23b2b1f188f545034ce847391a96258ee4d88c11c916a57d232d19909f6dd0481bdf1d977ee8059149033de8e90b4a11de6a19219b12466431c99874ca8e12bb15340557105918ae6432564a38ee0415025fefa6b9476c48d46a7beb3813f0cf9893007bb903c59c5fe0e0b40178f30055303adb93f645eacfa4981a61728b41ef0123a806b6e69b1411839cf5bebb26aedfee616852f3dfe66a34d57ee032b6f1820e9f1ec74d71444d1e8e07df3524be865fb06211d5d29473636768dde7a38b74e93405acd8e9d200b4bec5ff70a1243a90494b81b1e7417847960bd4665fe696098481a8443c0ea89d817fe961f15b501e32c14d9309f5c7e4e0258437eec59575ea8cb1466247b1b10ef0f746bf14634256ac58f406169b171946846f3063de6a8856ff2d60a8ca8265e6d14c8de1ab27917b813071929f321ef0aad64d99ca1ccb65013c87e90abde01a9a3b6b88381fcb0e9925e372779ddc773cf11f3c3fbf6ac294f3fa5cefa04487442db2621f5646670cc36cf1f635c274c9fc8043048b4a745de95e630116e68647bf7405af382daf384fddbcd3e87c6e1887ef5b3ac52aa1654e96495b9db985c5e6e6fe508a92ccf9f28f54b1df8a90fe9935c07c83dd194ad336bac105e647c618ac58168013b91ae78ebe38ab3b5a9ec3ad86b9debdb65f7967b642914e6199b872477d1d33b19500adabb72dad3023e0b7f431099174aaaaf277dc498401ed5c9c582e62f21951bf6177d07a096b3c033e723deb25d766284d6c706cc498523981c5fb258847cf525f28919ad48c00730f8a5e90f0f185277585eb8328395fbe61ef42d55213b6f3c8edf79918605fcf820bfd16aa215e63410d9fe73edbfd2463e2b5435ee829d46ab933a33a6badc11fc435bcb8408f912d4e9eb9f77b5cc4b205f422af88162b0d214c2b9eca84ca36c01ad78600f1001243d8725b8fd6106fc864bae71e5494cde7efcff20c6189f8dc3aad7e6fec6f8f89b3a14d88f79617dcf8fe6ac48bd2550b4479ea5595aeb27a3c51c3e1d620ace3e60d9390e5383afccc063811ee287a56d2272ff945c4d09e97bd1d7c6b5c99037e433fd7067c0b3144d066f5f0adb5661c6324f1ed34f6adeeacc3e158eff2306283e29444c2e981ecc0d91de43d90aad90b78c6f9be030c31c85f746d49a298a2aa9659ed8d28fed4dde4c39d69096171237474b267d678d6908e0e342b420c116dd7f78031d7bebf08d33567598f835d02edc5803d755f0bb9b3ff4a144892a8dd974659b49377c169db9894f6c4e5b3046ca67936adabebaba06e3d05ced37dbb5b4c15f638c679bb864a6392346fc41cdeb9e680fabfd9980484a09aa51b431c9e76bb63fb197dda66aa6a0af5d98ffb4031e5b2dcedc8ce20c398ad6295a9cdf6db29bff1158cbb021c801ef84043ac988b9d8ff3606fd00d9d82e3c89ff2d978abe836c00cdc53f4945403571854ca6184006e1cf8c6bdf00f98660691b1949c35d8814f6526188f0e860f6f76b8f290c6161957522d8cf023d94fe2eb7f2db516fb4d191a4b5f3df3b0a7e3a96c0e9e1d96a573216398f8ad0c9d3c2929edf45950b02a43f7195b950a5e4b84323c5ccea9f1f815c24579a4567b9be1e856eacf4101f2570d5b1282fd93ed35d22a35f8da729d6a4e365f6c881fe14e9d2267f6bff78c3c9d67835155a29fbd71ff191549bbd6456ff6336b013fcb17db16cf6bbab65810fc75ea9d654232843b09ad0f74b7fbb4a430b7436a432acc2404d23d17414be482b352f33415b245514c50c3d143ed7176f1037b64a6e099316cefd641a53155ed41e23dd7d5357f7064d6571515f2ea90bc531952a2b54fe15bf58f931c73c814cf832b0a17c4809570eb5075772b116be46d026682cda176680b33f8ec06b24b48cf45fb91a5b30dc26bdd4bacfc7b73e1048daf9874b198722c26c8f94ae70d4374be8340e29dfd70cb707695d5eca245b7e151685f8b5954e013c45d10ebdcb07a78e8168dcd5d42f030a20e15a13dd72be39d047aa4410ffddfb5a7f3fba0b2bb9350115a1952834f0c18077b7d48981ab23ee30cda90ee17cc2d218be952f921ddd2d7c551081e2d9c888e41aaa36fe14583c2dbd63a2f329229e843344f1e63d3ceac03e96c2245b3faf3bc48c9be28ffd7af9d1b8825ac969827018e1b291f11e2c28738df2e40dddce890057d408837a78b40473970138e0afdda5ddb985e5e14da943ba803804245ece89daed49aa59e1ff750381cc6af10b83f68736ded4cf752d1d3e6b1ddeb455aa07615a8014bd408ca2736b4ff745111b0920ea25ab6d140e9dd1f2703a94616a519ec713320000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0200000000000000000000007f000001901f000000000a000002a10f010b00000000000000776972652d636f6d706174100e000000f153650000000010ff536500000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a104000000000000002b6e0177ed0c000000000000f715d66397f34277da39e76a619b9367833d5c083a5a5605f794e5d6fbe515fa05cf2b5f99412e3a5e2140aa49e18b64386863203a14287baaef904a76ded501d4bc58bdfc8d45edd362ec147bea7bd2899690dbfd0b39db4cb49388096c270e34a0cadde49bb6c975127e5452e3f49a51a5778a7618f9c2feced76e5cea6a1b65039a568fc12ec3086a42099f9ba2fe969d6a8172a5743ed7379ce90bd2f9c0b5920454f1c2810b2d8278775c69896a2607635996a920d73e07c9dd229e2954d6129bd45acd24ce8fb0bcdf69ef405163507428ee706e37e0e5f6a4b15353a8d6e5883d264ad3de2ba16aa54e3842f3a2ad41cf3da405021ca1e738e1b537c84f7ae103498321143224d549830358e17853a3d494d6d383edb943a55c4eece7754e4eca5bc6c5babd9c16531f81f833ca7a8a01ba6b4e3510fff09b8a64420fca99931a8adac98456f55e07818cc28d2158c610a4afb4cd47367a62a8bf08abff300e6c4e959ac9dff883c89a737688830124c5a7f93bc0909230e2246e7f032b86b23a54eab835987d51967f5a569db61e7a2aaf7a8623958ffa9ac38e0037049546c4cd7fc13756349bf7a2d515204b025955432984a04e956a7a723d5224d5ece9e9863e31dcf0bdabff0d47f6e73d61889d97e878cf1ed6b0aeb87d8c32bc6efc39c9ab381d156feff55df12590ff7176be25ddf8e8ab3ee0a5d11d62a8f7f851d936c99cea77877952b972c3c0ec4dd458e12e810108f4b8bcd694bbc33decd8b648b28b70c5079ff46efcf764ca74d7ea014a984c8e64cc1986d6c9bb7d874354f016cced01800bacea4925ac8be0b5454f2574318a99c36fb71db397196fbbc8625dc39ccc100ce5f78d65d4a5d71ab70331ba2add3658625920ecd3cf0ba68571a41342dbe5af808f83e943d597f7db0b87f85ef6f49d142b1a229d5548147c289ed5231d1e26dc8fc4db64a0466bd32b93679753d6766891fa1b16aa6f33dfdbca221b696fc291ee524485dd78042d3e30023d73891dfdac1f6951ad1026a575b3bf9086b6718a1d1fccad18b02ec5edeb7bdf62b744bc38180e79d02d6a74ceff759e7a64393c2526a656602199b0b50293ec5fb3cd54bae7353afe6247e75f0551c2c4723a35a20e15eb5f8b0baae09b509d60ca1e678a645a967b354d48f25f35ae0131a3a229c404c9b674211361a553e7251a5cc632cb4eeb12c6435985edc044ba10f66623bb9faa6bf2b3bf0175e88fcc966ad3c385c138be759857d1493d07ee5223f6f0da86acf02711aa6af63808f3d98cb10b5315e2200159917e2e7536d41451465b03813fb4955bff9ae0929e6a8d320b1f9a043c205aa40211fff51330ceddf86e70bc5a81de41bb9faa132c7ab939e4e22c4b856c67b302a8e1b6807626fc0f3946811628744b58c6e4c796c03e020a6f5c984eab30639b5e2c9ee06a72d4c0af76b35dcccc17cfab3a0a64c122163d676dad6eaaf72c100e7c9ca0d57be1fc6f23273648d776a6306fb9555007a7728b41b2218b71637bb8ff65af41a2f7b56d599feca4b345c089973a96d011923debbee188f1a41d392b08fb68783d0f0c3cdb3ec9796c2e6797109f448f783658c3993cc8075e1d7787a9ee6e9838a8248ceae39626e63d7c3a68f80adb67c147623757520548141ae4f6f14272cd65e04eaf007eebf2e41ab9c5ca814b810e23e3dccca0cd19748908ed812dfebe45e813a36b92ec8139e8f88f0b9af69fd965eaa7654ae867af95a10a2fb93538e0a6417efefc973874be302ba50f63534d8f8544cb0a4b64484dbd3b4a67bbbfaf5ad6c1cc7d38d92b815166c37edcbacc906c0672889842b6a33b02cc37c843e57893fe588890bf71186da06a4f9e57d5682d5bebd845253c00e513023322210388e91ba8e54c0c7233bfc53dfb83c2b2b3f74ed457013416903587d1bd46856f3922243471beaee5ae6272cf112230ed3a7a50b3f2e0255fa9ef0753038804802a9eb0649681e505970e6ac35af956fae228b461902391c981c07434129fa2cfd7c1a5757c265e23aabb24929843bff6ca6a5b7da68579e493eafaed86ac472cd74cccd56e5e7a49c2c6a2676f8f33f411d3d0b0a3f79844ad343e924ce7eb1d5cd974e0e66ec6a5a0779f016e9291379d0e52b38de9992b1b6f0420e17d824eaf45275c93298c9810e15027a3ec1201e230207ee593e411f0c66373d23c44b67e52a69ba10cb0b90cd0176d1d4784ba0721de091b3e29581e3e24c1b293606e276b369d17e05ce239fe94f960ea3987069668abd5819786288516c3619d8be00829964f0021c532afb8ece55b61c43c86d7c25eac9d7e8d586dc33231076bfd562e808a5009157d1db6fb034805ab5d31b1f76a09eee993d19bae5c084c94578448e2a280a84ba4de2c244a6a6e1e94448b2e970e02016c51ec8e169e86aae91f92f2bb057c9bfaaf4151adf293a2ec42e3ad3d0542deb9330e549e496f5c2002db73ca3e1c34fd3743081851e087ed0b1f114a7c5bf7bdf1396c641d6efa40a78a13725b6373d50122105273f721253971dd6febace83213bdc2b36399fad172e4f2c8de6a7597b8c603b395e5519f0bdb720111792dab86f199faacaaedaa005bad8d1d04f4d2a5cb1ac04fbb05a206aa8840b94819651f87bb21094a0055ba0532f2d8de48f6989244363024b0f3238dbadedd56705a1a5233bc1e472a1fe20bb04c5d4a97a03c469ccbd22fa4f7b0192879f6d9233fdcf760eff4b7f76c169f15839b760cf2436c31b66699edc4854f897087dc5b47a5a05939d0ba35c1a8f5570ea1e3c74d835c414cce9cfad4f8c689ff3da7965bdbe4c2c47f98190c3be6a572404a5a9e764291e454b8bdbb9ff4a540617ff63c17b247bb5df63054778914df8f6470b17deb2fb1643aac8517a427390acac26017a8faba4e0ecf5c882ffc4fc3ffa6a2227ab93afb315f374cd0243dae3c58e90bfda9330f7f033a291ae0172b74089ca0749d2a20a8998248e8f8539b4d60bc871d4c11b4054265d94802bcbddef2c2846b1682705295443c7d5f67170beb19035e2c9c93411c73fb36c3e2365c7c6de1445b0aeb0755a91e022eaa5a123e87cd6b3e37fc2b19ee5b7e5042e0b6f5966e4ddc70fee8092cef0034ca76f2a776c864c9d35ed0d42fb307b3a6f153a16d8ed0dfc4ae0498547b5c963df78e4eb9dc17901b414ccc71eb1f63dc5a3a23765de4adbbefc82d12dec01ff4affe0962835fd5ba5fe39a9af027c6250ecbc8b41e297e7a3f8034962b2d77fb3f31cde02d17294b07658bd83fa21568ace67634b646b5b417e6dd2a13f46e2d73793653588d3b64673dbcf7b8ac4246676d82194a9f1c202a1d68ba86364216232ff4686e7cf789cd57526c41539a47fe0b5309c0ceb69a038fac582f33de570f5191c3c5ff0a8083a2d7475e6ef68d4e757b97c101d6c4cebbed1f6ce99678692062a879090d4fc6833aba2fc037048752f7745833062ebf99a91d6ccc243d561a41b290355ac93d79a3314adc4a0b22b0967697f65d5ea6556f98ac09e165ab4321aa49c45d7cfcd8caa1c04e40037f80e0d94872ebd62e92802983b857023b9949c75574f2748bc0fa76db3677588bb8059d83ce75a4f9b2c51a4bac6cb72e1caae0faa3d4911e42ba3a333a74f8d2c90a883f835184366f7a1568104bf76cd8a52e8b8807ff9f647b2ecdb7cadfab6b5a3b4069fa6a308fface4d32ed5811df0963f7d41736d4795559637f505361aae82000447f8757994b5ff56eed9650aa528315b6e02dd58cde76b545a063ce35cf1bfca0443cc209436d4152847626f09bd313aeeb61ebd241f62d51df185adc61bdf3e224dbb60d7029cda144d691571b684636465115e12013d061f626c5ea524d78226a9c7d4099eb908456e1c2391e6c89bbb5d825fc6d869c6a43d561a7c58af5fc120b50c62145ff02ab9e510bfecb377c62e99c8db627ff459451e9485f45dfbd7da4406eac0058246c1a4e0fc753e1a94fa1cc1ba41b2f125731f053ad8aa71e51529c6b3839199d8d29bdb0774634ec290e0370dee871af818e9866bdad49364c362f7c1a6df2b52e2b2b76da320efc8b5d3d562c9465a99a407f2dafca94478b684fefbc488eec76049c02d0c511497cad6c2feb942e06b3286cab73df8f951b5a5019ac9eedfaa7d8f7b3badd069dcef9b05f6631d210c0cbfbbcce675ec60372137f76a58083b3c12d2463faef2e3e22c8f6b26d787904ef615c64b6c229cbc107c68a1717ea616da7313bfddf59714ff2bc950fc5514a110688a0d57d0d23e23ebdcbd899bb8efa1446689f44b73c5b95e5ca7d7e64498e98c47028c90f64a1b9ce0ef19fbbfee2fee5f8eec60d95d0e3a3042f212d56aa7c5f23612afa54d0464ce3e093033530ca4d011ec6254d05771a62d2dfa9e96d3c3446e1b15321b30cb4f3b1d3c28e6086757e0880696dda8d2c88f7e311a798601ef559e68a0d2f526cb1dbe684a1428946216618959efe98b70d72b3b45189819e694174860e87502b87e521254fb411c9392c7f499d994785b3afd3677d9d301637616c6e80cddde4556dafc2d20a1230405a629398bbc2ea1191bfd8da38767a91a6aeced35152768b9698a200000000000000000000090e191e262d0000000000000000";

/// Fixed inputs the fixture was built from. The committed test asserts the
/// parsed fixture carries exactly these field values.
const FIXTURE_DOMAIN: &str = "wire-compat.dark";
const FIXTURE_ALIAS: &str = "wire-compat";
const FIXTURE_TTL: u32 = 3600;
const FIXTURE_REGISTERED_AT: u64 = 1_700_000_000;
const FIXTURE_EXPIRES_AT: u64 = 1_700_003_600; // registered_at + ttl, as the register path computes
const FIXTURE_ENCRYPTION_PUBLIC_KEY: [u8; 32] = [0x5a; 32];
const FIXTURE_OWNER_ID: [u8; 32] = [0xa1; 32];
const FIXTURE_LIBP2P_PEER_ID: [u8; 4] = [0x2b, 0x6e, 0x01, 0x77];
const FIXTURE_ADDRESSES: [(u8, u8, u8, u8, u16); 2] = [
    (127, 0, 0, 1, 8080),
    (10, 0, 0, 2, 4001),
];

/// Build the deterministic fixture record (unsigned) from the fixed inputs.
fn build_fixture_record(signing_public_key: Vec<u8>) -> DarkDomainRecord {
    let addresses = FIXTURE_ADDRESSES
        .iter()
        .map(|(a, b, c, d, port)| NetworkAddress::new([*a, *b, *c, *d], *port))
        .collect();
    DarkDomainRecord {
        domain: FIXTURE_DOMAIN.to_string(),
        signing_public_key,
        encryption_public_key: FIXTURE_ENCRYPTION_PUBLIC_KEY.to_vec(),
        addresses,
        alias: Some(FIXTURE_ALIAS.to_string()),
        ttl: FIXTURE_TTL,
        registered_at: FIXTURE_REGISTERED_AT,
        expires_at: FIXTURE_EXPIRES_AT,
        owner_id: PeerId::from_bytes(FIXTURE_OWNER_ID),
        libp2p_peer_id: FIXTURE_LIBP2P_PEER_ID.to_vec(),
        signature: vec![],
        metadata: HashMap::new(),
    }
}

/// Deserializes the committed `.dark` fixture, checks its field values and
/// ML-DSA signature, and asserts byte-for-byte re-serialization.
///
/// Scope: `DarkDomainRecord` contains no dalek-derived type, so this fixture
/// is BUMP-INVARIANT by construction — it pins the record ENVELOPE (bincode
/// layout, the `0x01` prefix, ML-DSA signature self-consistency), NOT the
/// ed25519/x25519 crypto. The RFC 7748 and RFC 8032 KATs are the bump
/// evidence.
#[test]
fn test_dark_record_wire_compat_vector() {
    let fixture = hex::decode(FIXTURE_HEX).expect("fixture hex must decode");

    // (1) The fixture parses through the production prefix rule: the DHT
    // value must start with `DARK_DOMAIN_RECORD_PREFIX`, followed by a
    // bincode `DarkDomainRecord` (the same check + deserialize that the
    // private `parse_dark_prefixed` in dht_validation/record_validator.rs
    // performs).
    assert_eq!(
        fixture.first(),
        Some(&DARK_DOMAIN_RECORD_PREFIX),
        "fixture must carry the dark-domain prefix byte"
    );
    let parsed: DarkDomainRecord =
        bincode::deserialize(&fixture[1..]).expect("fixture must deserialize");

    // (2) Field values match the fixed inputs the fixture was built from.
    let expected_addresses = FIXTURE_ADDRESSES
        .iter()
        .map(|(a, b, c, d, port)| NetworkAddress::new([*a, *b, *c, *d], *port))
        .collect::<Vec<_>>();
    assert_eq!(parsed.domain, FIXTURE_DOMAIN);
    assert_eq!(parsed.encryption_public_key, FIXTURE_ENCRYPTION_PUBLIC_KEY.to_vec());
    assert_eq!(parsed.addresses, expected_addresses);
    assert_eq!(parsed.alias, Some(FIXTURE_ALIAS.to_string()));
    assert_eq!(parsed.ttl, FIXTURE_TTL);
    assert_eq!(parsed.registered_at, FIXTURE_REGISTERED_AT);
    assert_eq!(parsed.expires_at, FIXTURE_EXPIRES_AT);
    assert_eq!(parsed.owner_id, PeerId::from_bytes(FIXTURE_OWNER_ID));
    assert_eq!(parsed.libp2p_peer_id, FIXTURE_LIBP2P_PEER_ID.to_vec());
    assert!(parsed.metadata.is_empty());
    // The signing key and signature come from the one-time ML-DSA keypair;
    // their binding is proven cryptographically by (3). ML-DSA-65 sizes.
    assert_eq!(parsed.signing_public_key.len(), 1952, "ML-DSA-65 public key size");
    assert_eq!(parsed.signature.len(), 3309, "ML-DSA-65 signature size");

    // (3) The record's ML-DSA signature verifies against its own
    // `signing_public_key` over the record's signable bytes, through the
    // public `verify_signature` path (the same call `RecordValidator`
    // makes; `to_signable_bytes` itself is private).
    parsed
        .verify_signature()
        .expect("fixture signature must verify against its own signing key");

    // (4) Re-serializing the parsed record with the same prefix reproduces
    // the fixture bytes exactly — byte-for-byte equality is the real
    // wire-compat assertion.
    let mut reserialized = vec![DARK_DOMAIN_RECORD_PREFIX];
    reserialized.extend_from_slice(
        &bincode::serialize(&parsed).expect("parsed record must re-serialize"),
    );
    assert_eq!(reserialized, fixture, "wire format must be byte-stable");
}

/// Run ONCE on pre-bump code to (re)generate `FIXTURE_HEX`:
/// `cargo test -p qudag-network --test wire_compat -- --ignored --nocapture`
///
/// The committed fixture must NEVER be regenerated — it is the pre-bump
/// baseline the dalek bump is proven against. Regenerating after the bump
/// would make the test vacuous.
#[test]
#[ignore = "one-shot fixture generator; the committed FIXTURE_HEX must never be regenerated"]
fn dump_dark_record_fixture() {
    let keypair = MlDsaKeyPair::generate(&mut rand::thread_rng()).expect("ML-DSA keygen");
    let mut record = build_fixture_record(keypair.public_key().to_vec());
    record.sign(&keypair).expect("ML-DSA sign");

    // Serialize exactly as the register path does: prefix + bincode.
    let mut value = vec![DARK_DOMAIN_RECORD_PREFIX];
    value.extend_from_slice(&bincode::serialize(&record).expect("serialize"));
    println!("FIXTURE_LEN = {} bytes", value.len());
    println!("FIXTURE_HEX = \"{}\";", hex::encode(&value));
}

// ---------------------------------------------------------------------------
// X25519 RFC 7748 known-answer vectors
// ---------------------------------------------------------------------------

// RFC 7748 §6.1: Alice and Bob private scalars.
const RFC7748_ALICE_SECRET: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];
const RFC7748_BOB_SECRET: [u8; 32] = [
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
];
// RFC 7748 §6.1: public keys.
const RFC7748_ALICE_PUBLIC: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];
const RFC7748_BOB_PUBLIC: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];
// RFC 7748 §6.1: shared secret.
const RFC7748_SHARED_SECRET: [u8; 32] = [
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
    0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
];

/// Test-only RNG whose `fill_bytes` emits one fixed 32-byte value.
///
/// `EphemeralSecret` (the type `shadow_address.rs` uses) has no ungated
/// fixed-scalar constructor in x25519-dalek 3.x (`StaticSecret` is behind
/// the `static_secrets` feature), but `random_from_rng` only calls
/// `fill_bytes` on 32 bytes and wraps them — so feeding it a fixed RNG is
/// an equivalent fixed-scalar constructor.
struct FixedScalarRng([u8; 32]);

impl TryRng for FixedScalarRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(self.0[0..4].try_into().unwrap()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(self.0[0..8].try_into().unwrap()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(32) {
            chunk.copy_from_slice(&self.0[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for FixedScalarRng {}

#[test]
fn test_x25519_rfc7748_kat() {
    let alice_secret = EphemeralSecret::random_from_rng(&mut FixedScalarRng(RFC7748_ALICE_SECRET));
    let bob_secret = EphemeralSecret::random_from_rng(&mut FixedScalarRng(RFC7748_BOB_SECRET));
    let alice_public = PublicKey::from(&alice_secret);
    let bob_public = PublicKey::from(&bob_secret);

    assert_eq!(alice_public.to_bytes(), RFC7748_ALICE_PUBLIC);
    assert_eq!(bob_public.to_bytes(), RFC7748_BOB_PUBLIC);

    let alice_shared = alice_secret.diffie_hellman(&bob_public);
    let bob_shared = bob_secret.diffie_hellman(&alice_public);

    assert_eq!(alice_shared.as_bytes(), RFC7748_SHARED_SECRET.as_slice());
    assert_eq!(bob_shared.as_bytes(), RFC7748_SHARED_SECRET.as_slice());
}

// ---------------------------------------------------------------------------
// ed25519 RFC 8032 known-answer vectors
// ---------------------------------------------------------------------------

/// One RFC 8032 §7.1 TEST vector, verbatim (hex, lowercase).
struct Rfc8032Kat {
    vector: u32,
    secret_key: &'static str,
    public_key: &'static str,
    message: &'static str,
    signature: &'static str,
}

const RFC8032_KAT: [Rfc8032Kat; 3] = [
    Rfc8032Kat {
        vector: 1,
        secret_key: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        public_key: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        message: "",
        signature:
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    Rfc8032Kat {
        vector: 2,
        secret_key: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        public_key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature:
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
    Rfc8032Kat {
        vector: 3,
        secret_key: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        public_key: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        message: "af82",
        signature:
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
];

#[test]
fn test_ed25519_rfc8032_kat() {
    for kat in RFC8032_KAT {
        let secret: [u8; 32] = hex::decode(kat.secret_key)
            .expect("secret key hex must decode")
            .try_into()
            .expect("secret key must be 32 bytes");
        let message = hex::decode(kat.message).expect("message hex must decode");
        // ed25519-dalek 3.x: `from_bytes` is infallible.
        let signing_key = SigningKey::from_bytes(&secret);

        // The public key derived from the secret key must match the RFC.
        let expected_public = hex::decode(kat.public_key).expect("public key hex must decode");
        assert_eq!(
            signing_key.verifying_key().to_bytes(),
            expected_public.as_slice(),
            "RFC 8032 TEST {} public key mismatch",
            kat.vector
        );

        // ed25519 is deterministic: the produced signature must match the
        // RFC byte-for-byte.
        let sig = signing_key.sign(&message);
        let expected_sig = hex::decode(kat.signature).expect("signature hex must decode");
        assert_eq!(
            sig.to_bytes(),
            expected_sig.as_slice(),
            "RFC 8032 TEST {} signature mismatch",
            kat.vector
        );

        // And the signature must verify against the derived public key.
        signing_key
            .verifying_key()
            .verify(&message, &sig)
            .unwrap_or_else(|e| panic!("RFC 8032 TEST {} signature must verify: {e}", kat.vector));
    }
}
