/**
 * Test data, copied from the specifications (never from this lab's output).
 *
 *  MILENAGE_SETS — TS 35.208 V19.0.0 §4.3 (design conformance test data), sets 1
 *    and 3–20. §4.3.2 "Test Set 2" in V19.0.0 (and already in V15.0.0) repeats
 *    Set 1's values, so Set 2 is taken from TS 35.207 V19.0.0 (implementers' test
 *    data), whose first six sets TS 35.208 says it shares.
 *  RIJNDAEL_SETS — TS 35.208 V19.0.0 §3.3.2.
 *  INTERMEDIATES — TS 35.207 V19.0.0 §4.3–4.8 (f1/f1*), §5.3–5.8 (f2, f5, f3:
 *    rows b, c, d), §6.3–6.8 (f4, f5*): b = TEMP ⊕ OPc, c = the second encryption's
 *    input, d = its output before OPc is XORed in.
 *  FIPS197_C1 — FIPS 197-upd1 Appendix C.1 (AES-128).
 *  RFC9048 — RFC 9048 Appendix D, Cases 1 and 2 (MILENAGE Test Set 19, then
 *    CK′ ‖ IK′ = KDF(CK ‖ IK; FC 0x20, network name, SQN ⊕ AK), TS 33.402 A.2).
 */
export interface MilenageSet {
  readonly id: number;
  readonly source: string;
  readonly k: string; readonly rand: string; readonly sqn: string; readonly amf: string; readonly op: string; readonly opc: string;
  readonly f1: string; readonly f1s: string; readonly f2: string; readonly f3: string; readonly f4: string; readonly f5: string; readonly f5s: string;
}
export const MILENAGE_SETS: readonly MilenageSet[] = [
 {
  "id": 1,
  "source": "TS 35.208 V19.0.0 \u00a74.3.1",
  "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
  "rand": "23553cbe9637a89d218ae64dae47bf35",
  "sqn": "ff9bb4d0b607",
  "amf": "b9b9",
  "op": "cdc202d5123e20f62b6d676ac72cb318",
  "opc": "cd63cb71954a9f4e48a5994e37a02baf",
  "f1": "4a9ffac354dfafb3",
  "f1s": "01cfaf9ec4e871e9",
  "f2": "a54211d5e3ba50bf",
  "f3": "b40ba9a3c58b2a05bbf0d987b21bf8cb",
  "f4": "f769bcd751044604127672711c6d3441",
  "f5": "aa689c648370",
  "f5s": "451e8beca43b"
 },
 {
  "id": 2,
  "source": "TS 35.207 V19.0.0 \u00a74.4, \u00a75.4, \u00a76.4 (TS 35.208 V19.0.0 \u00a74.3.2 repeats Set 1)",
  "k": "0396eb317b6d1c36f19c1c84cd6ffd16",
  "rand": "c00d603103dcee52c4478119494202e8",
  "sqn": "fd8eef40df7d",
  "amf": "af17",
  "op": "ff53bade17df5d4e793073ce9d7579fa",
  "opc": "53c15671c60a4b731c55b4a441c0bde2",
  "f1": "5df5b31807e258b0",
  "f1s": "a8c016e51ef4a343",
  "f2": "d3a628ed988620f0",
  "f5": "c47783995f72",
  "f3": "58c433ff7a7082acd424220f2b67c556",
  "f4": "21a8c1f929702adb3e738488b9f5c5da",
  "f5s": "30f1197061c1"
 },
 {
  "id": 3,
  "source": "TS 35.208 V19.0.0 \u00a74.3.3",
  "k": "fec86ba6eb707ed08905757b1bb44b8f",
  "rand": "9f7c8d021accf4db213ccff0c7f71a6a",
  "sqn": "9d0277595ffc",
  "amf": "725c",
  "op": "dbc59adcb6f9a0ef735477b7fadf8374",
  "opc": "1006020f0a478bf6b699f15c062e42b3",
  "f1": "9cabc3e99baf7281",
  "f1s": "95814ba2b3044324",
  "f2": "8011c48c0c214ed2",
  "f3": "5dbdbb2954e8f3cde665b046179a5098",
  "f4": "59a92d3b476a0443487055cf88b2307b",
  "f5": "33484dc2136b",
  "f5s": "deacdd848cc6"
 },
 {
  "id": 4,
  "source": "TS 35.208 V19.0.0 \u00a74.3.4",
  "k": "9e5944aea94b81165c82fbf9f32db751",
  "rand": "ce83dbc54ac0274a157c17f80d017bd6",
  "sqn": "0b604a81eca8",
  "amf": "9e09",
  "op": "223014c5806694c007ca1eeef57f004f",
  "opc": "a64a507ae1a2a98bb88eb4210135dc87",
  "f1": "74a58220cba84c49",
  "f1s": "ac2cc74a96871837",
  "f2": "f365cd683cd92e96",
  "f3": "e203edb3971574f5a94b0d61b816345d",
  "f4": "0c4524adeac041c4dd830d20854fc46b",
  "f5": "f0b9c08ad02e",
  "f5s": "6085a86c6f63"
 },
 {
  "id": 5,
  "source": "TS 35.208 V19.0.0 \u00a74.3.5",
  "k": "4ab1deb05ca6ceb051fc98e77d026a84",
  "rand": "74b0cd6031a1c8339b2b6ce2b8c4a186",
  "sqn": "e880a1b580b6",
  "amf": "9f07",
  "op": "2d16c5cd1fdf6b22383584e3bef2a8d8",
  "opc": "dcf07cbd51855290b92a07a9891e523e",
  "f1": "49e785dd12626ef2",
  "f1s": "9e85790336bb3fa2",
  "f2": "5860fc1bce351e7e",
  "f3": "7657766b373d1c2138f307e3de9242f9",
  "f4": "1c42e960d89b8fa99f2744e0708ccb53",
  "f5": "31e11a609118",
  "f5s": "fe2555e54aa9"
 },
 {
  "id": 6,
  "source": "TS 35.208 V19.0.0 \u00a74.3.6",
  "k": "6c38a116ac280c454f59332ee35c8c4f",
  "rand": "ee6466bc96202c5a557abbeff8babf63",
  "sqn": "414b98222181",
  "amf": "4464",
  "op": "1ba00a1a7c6700ac8c3ff3e96ad08725",
  "opc": "3803ef5363b947c6aaa225e58fae3934",
  "f1": "078adfb488241a57",
  "f1s": "80246b8d0186bcf1",
  "f2": "16c8233f05a0ac28",
  "f3": "3f8c7587fe8e4b233af676aede30ba3b",
  "f4": "a7466cc1e6b2a1337d49d3b66e95d7b4",
  "f5": "45b0f69ab06c",
  "f5s": "1f53cd2b1113"
 },
 {
  "id": 7,
  "source": "TS 35.208 V19.0.0 \u00a74.3.7",
  "k": "2d609d4db0ac5bf0d2c0de267014de0d",
  "rand": "194aa756013896b74b4a2a3b0af4539e",
  "sqn": "6bf69438c2e4",
  "amf": "5f67",
  "op": "460a48385427aa39264aac8efc9e73e8",
  "opc": "c35a0ab0bcbfc9252caff15f24efbde0",
  "f1": "bd07d3003b9e5cc3",
  "f1s": "bcb6c2fcad152250",
  "f2": "8c25a16cd918a1df",
  "f3": "4cd0846020f8fa0731dd47cbdc6be411",
  "f4": "88ab80a415f15c73711254a1d388f696",
  "f5": "7e6455f34cf3",
  "f5s": "dc6dd01e8f15"
 },
 {
  "id": 8,
  "source": "TS 35.208 V19.0.0 \u00a74.3.8",
  "k": "a530a7fe428fad1082c45eddfce13884",
  "rand": "3a4c2b3245c50eb5c71d08639395764d",
  "sqn": "f63f5d768784",
  "amf": "b90e",
  "op": "511c6c4e83e38c89b1c5d8dde62426fa",
  "opc": "27953e49bc8af6dcc6e730eb80286be3",
  "f1": "53761fbd679b0bad",
  "f1s": "21adfd334a10e7ce",
  "f2": "a63241e1ffc3e5ab",
  "f3": "10f05bab75a99a5fbb98a9c287679c3b",
  "f4": "f9ec0865eb32f22369cade40c59c3a44",
  "f5": "88196c47986f",
  "f5s": "c987a3d23115"
 },
 {
  "id": 9,
  "source": "TS 35.208 V19.0.0 \u00a74.3.9",
  "k": "d9151cf04896e25830bf2e08267b8360",
  "rand": "f761e5e93d603feb730e27556cb8a2ca",
  "sqn": "47ee0199820a",
  "amf": "9113",
  "op": "75fc2233a44294ee8e6de25c4353d26b",
  "opc": "c4c93effe8a08138c203d4c27ce4e3d9",
  "f1": "66cc4be44862af1f",
  "f1s": "7a4b8d7a8753f246",
  "f2": "4a90b2171ac83a76",
  "f3": "71236b7129f9b22ab77ea7a54c96da22",
  "f4": "90527ebaa5588968db41727325a04d9e",
  "f5": "82a0f5287a71",
  "f5s": "527dbf41f35f"
 },
 {
  "id": 10,
  "source": "TS 35.208 V19.0.0 \u00a74.3.10",
  "k": "a0e2971b6822e8d354a18cc235624ecb",
  "rand": "08eff828b13fdb562722c65c7f30a9b2",
  "sqn": "db5c066481e0",
  "amf": "716b",
  "op": "323792faca21fb4d5d6f13c145a9d2c1",
  "opc": "82a26f22bba9e9488f949a10d98e9cc4",
  "f1": "9485fe24621cb9f6",
  "f1s": "bce325ce03e2e9b9",
  "f2": "4bc2212d8624910a",
  "f3": "08cef6d004ec61471a3c3cda048137fa",
  "f4": "ed0318ca5deb9206272f6e8fa64ba411",
  "f5": "a2f858aa9e5d",
  "f5s": "74e76fbbec38"
 },
 {
  "id": 11,
  "source": "TS 35.208 V19.0.0 \u00a74.3.11",
  "k": "0da6f7ba86d5eac8a19cf563ac58642d",
  "rand": "679ac4dbacd7d233ff9d6806f4149ce3",
  "sqn": "6e2331d692ad",
  "amf": "224a",
  "op": "4b9a26fa459e3acbff36f4015de3bdc1",
  "opc": "0db1071f8767562ca43a0a64c41e8d08",
  "f1": "2831d7ae9088e492",
  "f1s": "9b2e16951135d523",
  "f2": "6fc30fee6d123523",
  "f3": "69b1cae7c7429d975e245cacb05a517c",
  "f4": "74f24e8c26df58e1b38d7dcd4f1b7fbd",
  "f5": "4c539a26e1fa",
  "f5s": "07861e126928"
 },
 {
  "id": 12,
  "source": "TS 35.208 V19.0.0 \u00a74.3.12",
  "k": "77b45843c88e58c10d202684515ed430",
  "rand": "4c47eb3076dc55fe5106cb2034b8cd78",
  "sqn": "fe1a8731005d",
  "amf": "ad25",
  "op": "bf3286c7a51409ce95724d503bfe6e70",
  "opc": "d483afae562409a326b5bb0b20c4d762",
  "f1": "08332d7e9f484570",
  "f1s": "ed41b734489d5207",
  "f2": "aefa357beac2a87a",
  "f3": "908c43f0569cb8f74bc971e706c36c5f",
  "f4": "c251df0d888dd9329bcf46655b226e40",
  "f5": "30ff25cdadf6",
  "f5s": "e84ed0d4677e"
 },
 {
  "id": 13,
  "source": "TS 35.208 V19.0.0 \u00a74.3.13",
  "k": "729b17729270dd87ccdf1bfe29b4e9bb",
  "rand": "311c4c929744d675b720f3b7e9b1cbd0",
  "sqn": "c85c4cf65916",
  "amf": "5bb2",
  "op": "d04c9c35bd2262fa810d2924d036fd13",
  "opc": "228c2f2f06ac3268a9e616ee16db4ba1",
  "f1": "ff794fe2f827ebf8",
  "f1s": "24fe4dc61e874b52",
  "f2": "98dbbd099b3b408d",
  "f3": "44c0f23c5493cfd241e48f197e1d1012",
  "f4": "0c9fb81613884c2535dd0eabf3b440d8",
  "f5": "5380d158cfe3",
  "f5s": "87ac3b559fb6"
 },
 {
  "id": 14,
  "source": "TS 35.208 V19.0.0 \u00a74.3.14",
  "k": "d32dd23e89dc662354ca12eb79dd32fa",
  "rand": "cf7d0ab1d94306950bf12018fbd46887",
  "sqn": "484107e56a43",
  "amf": "b5e6",
  "op": "fe75905b9da47d356236d0314e09c32e",
  "opc": "d22a4b4180a5325708a5ff70d9f67ec7",
  "f1": "cf19d62b6a809866",
  "f1s": "5d269537e45e2ce6",
  "f2": "af4a411e1139f2c2",
  "f3": "5af86b80edb70df5292cc1121cbad50c",
  "f4": "7f4d6ae7440e18789a8b75ad3f42f03a",
  "f5": "217af49272ad",
  "f5s": "900e101c677e"
 },
 {
  "id": 15,
  "source": "TS 35.208 V19.0.0 \u00a74.3.15",
  "k": "af7c65e1927221de591187a2c5987a53",
  "rand": "1f0f8578464fd59b64bed2d09436b57a",
  "sqn": "3d627b01418d",
  "amf": "84f6",
  "op": "0c7acb8d95b7d4a31c5aca6d26345a88",
  "opc": "a4cf5c8155c08a7eff418e5443b98e55",
  "f1": "c37cae7805642032",
  "f1s": "68cd09a452d8db7c",
  "f2": "7bffa5c2f41fbc05",
  "f3": "3f8c3f3ccf7625bf77fc94bcfd22fd26",
  "f4": "abcbae8fd46115e9961a55d0da5f2078",
  "f5": "837fd7b74419",
  "f5s": "56e97a6090b1"
 },
 {
  "id": 16,
  "source": "TS 35.208 V19.0.0 \u00a74.3.16",
  "k": "5bd7ecd3d3127a41d12539bed4e7cf71",
  "rand": "59b75f14251c75031d0bcbac1c2c04c7",
  "sqn": "a298ae8929dc",
  "amf": "d056",
  "op": "f967f76038b920a9cd25e10c08b49924",
  "opc": "76089d3c0ff3efdc6e36721d4fceb747",
  "f1": "c3f25cd94309107e",
  "f1s": "b0c8ba343665afcc",
  "f2": "7e3f44c7591f6f45",
  "f3": "d42b2d615e49a03ac275a5aef97af892",
  "f4": "0b3f8d024fe6bfafaa982b8f82e319c2",
  "f5": "5be11495525d",
  "f5s": "4d6a34a1e4eb"
 },
 {
  "id": 17,
  "source": "TS 35.208 V19.0.0 \u00a74.3.17",
  "k": "6cd1c6ceb1e01e14f1b82316a90b7f3d",
  "rand": "f69b78f300a0568bce9f0cb93c4be4c9",
  "sqn": "b4fce5feb059",
  "amf": "e4bb",
  "op": "078bfca9564659ecd8851e84e6c59b48",
  "opc": "a219dc37f1dc7d66738b5843c799f206",
  "f1": "69a90869c268cb7b",
  "f1s": "2e0fdcf9fd1cfa6a",
  "f2": "70f6bdb9ad21525f",
  "f3": "6edaf99e5bd9f85d5f36d91c1272fb4b",
  "f4": "d61c853c280dd9c46f297baec386de17",
  "f5": "1c408a858b3e",
  "f5s": "aa4ae52daa30"
 },
 {
  "id": 18,
  "source": "TS 35.208 V19.0.0 \u00a74.3.18",
  "k": "b73a90cbcf3afb622dba83c58a8415df",
  "rand": "b120f1c1a0102a2f507dd543de68281f",
  "sqn": "f1e8a523a36d",
  "amf": "471b",
  "op": "b672047e003bb952dca6cb8af0e5b779",
  "opc": "df0c67868fa25f748b7044c6e7c245b8",
  "f1": "ebd70341bcd415b0",
  "f1s": "12359f5d82220c14",
  "f2": "479dd25c20792d63",
  "f3": "66195dbed0313274c5ca7766615fa25e",
  "f4": "66bec707eb2afc476d7408a8f2927b36",
  "f5": "aefdaa5ddd99",
  "f5s": "12ec2b87fbb1"
 },
 {
  "id": 19,
  "source": "TS 35.208 V19.0.0 \u00a74.3.19",
  "k": "5122250214c33e723a5dd523fc145fc0",
  "rand": "81e92b6c0ee0e12ebceba8d92a99dfa5",
  "sqn": "16f3b3f70fc2",
  "amf": "c3ab",
  "op": "c9e8763286b5b9ffbdf56e1297d0887b",
  "opc": "981d464c7c52eb6e5036234984ad0bcf",
  "f1": "2a5c23d15ee351d5",
  "f1s": "62dae3853f3af9d2",
  "f2": "28d7b0f2a2ec3de5",
  "f3": "5349fbe098649f948f5d2e973a81c00f",
  "f4": "9744871ad32bf9bbd1dd5ce54e3e2e5a",
  "f5": "ada15aeb7bb8",
  "f5s": "d461bc15475d"
 },
 {
  "id": 20,
  "source": "TS 35.208 V19.0.0 \u00a74.3.20",
  "k": "90dca4eda45b53cf0f12d7c9c3bc6a89",
  "rand": "9fddc72092c6ad036b6e464789315b78",
  "sqn": "20f813bd4141",
  "amf": "61df",
  "op": "3ffcfe5b7b1111589920d3528e84e655",
  "opc": "cb9cccc4b9258e6dca4760379fb82581",
  "f1": "09db94eab4f8149e",
  "f1s": "a29468aa9775b527",
  "f2": "a95100e2760952cd",
  "f3": "b5f2da03883b69f96bf52e029ed9ac45",
  "f4": "b4721368bc16ea67875c5598688bb0ef",
  "f5": "83cfd54db913",
  "f5s": "4f2039392ddc"
 }
];

export const RIJNDAEL_SETS: readonly { set: number; plaintext: string; ciphertext: string; key: string }[] = [
 {
  "set": 1,
  "plaintext": "ee36f7cf037d37d3692f7f0399e7949a",
  "ciphertext": "9e2980c59739da67b136355e3cede6a2",
  "key": "465b5ce8b199b49faa5f0a2ee238a6bc"
 },
 {
  "set": 2,
  "plaintext": "93cc3640c5d6a521d81235bd0882bf0a",
  "ciphertext": "009a9e0996561525f611667bbf79e226",
  "key": "0396eb317b6d1c36f19c1c84cd6ffd16"
 },
 {
  "set": 3,
  "plaintext": "8f7a8f0d108b7f2d97a53eacc1d958d9",
  "ciphertext": "5d9bce854decaf0da93d28b7e35f608c",
  "key": "fec86ba6eb707ed08905757b1bb44b8f"
 },
 {
  "set": 4,
  "plaintext": "68c98bbfab628ec1adf2a3d90c34a751",
  "ciphertext": "db2944cce8e683cd03fff19931a12135",
  "key": "9e5944aea94b81165c82fbf9f32db751"
 },
 {
  "set": 5,
  "plaintext": "a840b1dd60249aa322016b4b31daf3b8",
  "ciphertext": "02bffada7137c492c00e8452d8c76eaa",
  "key": "4ab1deb05ca6ceb051fc98e77d026a84"
 },
 {
  "set": 6,
  "plaintext": "d66789eff5996b9cffd89e0a77148657",
  "ciphertext": "bdf226fecf9ff9961e5c2621b764efb1",
  "key": "6c38a116ac280c454f59332ee35c8c4f"
 },
 {
  "set": 7,
  "plaintext": "8cbdb88c620ffe88f8ce0042a5052568",
  "ciphertext": "fe8d6888b5a5c146efea6660f7b4e699",
  "key": "523ace48994925ca0495efd50c7c71e2"
 },
 {
  "set": 8,
  "plaintext": "83a4dbccf3ff12e2154dbf45512b5a32",
  "ciphertext": "1c3aff64cd717a6e959c95c8b9cd7d3f",
  "key": "e4aee4faeeb2f93d43604f5f2e65ff25"
 },
 {
  "set": 9,
  "plaintext": "d117610c04f5d3d61d8cb6bc910a918b",
  "ciphertext": "21bc0073cc9aa7a38125777443f8663f",
  "key": "b2c211ec004d0323022e49ccd363c8ff"
 },
 {
  "set": 10,
  "plaintext": "9d7cf334be57ea4d37f28c8f8f0a7259",
  "ciphertext": "1591d87d8fa69176eae9fae902cd61a4",
  "key": "443c5a6759e04dc2c9c6e465823dd5b6"
 },
 {
  "set": 11,
  "plaintext": "0f3c382c488efe2d8ce7eaa77093a486",
  "ciphertext": "c59e066976d92f8e567b806f94fb09d2",
  "key": "23e5c9b18034df6421f22972c3bd2d93"
 },
 {
  "set": 12,
  "plaintext": "51c0d9dccb03b86043d378ea5f0dd0f8",
  "ciphertext": "ff00e5a1a02f75943b4a5a1e39bf5dc3",
  "key": "d6856512fd11bf4f91781e3b1ea9d8de"
 },
 {
  "set": 13,
  "plaintext": "886f7d2c6f1dc0cc851fdd4182e09d99",
  "ciphertext": "3f65bc17b47b645b0fbfbfe8da4269bf",
  "key": "e5e436d4593ef7cba221cd071ccadfdf"
 },
 {
  "set": 14,
  "plaintext": "dfb0cd055b43bd5b7a31c2940174b44f",
  "ciphertext": "32976e2ed7fb97b2bcaaba0080faf1e5",
  "key": "d9c9453e1b858f22dab53e2044e849de"
 },
 {
  "set": 15,
  "plaintext": "7ced704db8df58f44972cecc0531bc04",
  "ciphertext": "537724474cf17c9b105673b5f37581c8",
  "key": "38fe9997cbac8d9ac4fc78cc1fcb1e22"
 },
 {
  "set": 16,
  "plaintext": "878d0feead58387e1b4aaacfb6805e9f",
  "ciphertext": "e555cfb79663f0eafdcc966555d6498d",
  "key": "8d493a28f17cfb7de5be8354333a66f4"
 },
 {
  "set": 17,
  "plaintext": "29f852ce631605e31722fd873bc74208",
  "ciphertext": "d78106ad6fdae41c95dd2f7b5b479a79",
  "key": "5d73313916bde011c7c267000bfe2a9c"
 },
 {
  "set": 18,
  "plaintext": "8995e0d70281690a666070dbbd6f0f27",
  "ciphertext": "70b059adf647d183a18512a372ae683c",
  "key": "32448511c137459ff1d12c172cdf7262"
 },
 {
  "set": 19,
  "plaintext": "d1ce62efb1010adb2f6eabb263e16ee4",
  "ciphertext": "ec7fc8b110246889cff7293fe30c8465",
  "key": "93833efa7bb1316eebb3dbe320a5448d"
 },
 {
  "set": 20,
  "plaintext": "260a7f0098fe903e9bb255f656840627",
  "ciphertext": "91747de67effaff8578381ef27e497ec",
  "key": "09fa653acbf5acc83e307caa6e18aa67"
 }
];

export interface Intermediate {
  readonly K: string; readonly RAND: string; readonly SQN: string; readonly AMF: string; readonly OP: string;
  readonly in1: string; readonly opc: string; readonly temp: string; readonly rotIn1: string; readonly in1Block: string; readonly out1Enc: string; readonly f1: string; readonly f1s: string;
  readonly sec5: { b: string[]; c: string[]; d: string[]; e: string[] };
  readonly sec6: { b: string[]; c: string[]; d: string[]; e: string[] };
}
export const INTERMEDIATES: Readonly<Record<string, Intermediate>> = {
 "1": {
  "in1": "ff9bb4d0b607b9b9ff9bb4d0b607b9b9",
  "opc": "cd63cb71954a9f4e48a5994e37a02baf",
  "temp": "9e2980c59739da67b136355e3cede6a2",
  "rotIn1": "b73e2d9e81a7921632f87fa1234d26f7",
  "in1Block": "2917ad5b169e487183ce4aff1fa0c055",
  "out1Enc": "87fc31b2c19530fd496a36d0f3485a46",
  "f1": "4a9ffac354dfafb3",
  "f1s": "01cfaf9ec4e871e9",
  "K": "465b5ce8b199b49faa5f0a2ee238a6bc",
  "RAND": "23553cbe9637a89d218ae64dae47bf35",
  "SQN": "ff9bb4d0b607",
  "AMF": "b9b9",
  "OP": "cdc202d5123e20f62b6d676ac72cb318",
  "sec5": {
   "b": [
    "534a4bb402734529f993ac100b4dcd0d"
   ],
   "c": [
    "534a4bb402734529f993ac100b4dcd0c",
    "02734529f993ac100b4dcd0d534a4bb6"
   ],
   "d": [
    "670b5715163a3350ede7889bd41a7b10",
    "796862d250c1b54bf35540c985bbd364"
   ],
   "e": [
    "a54211d5e3ba50bf",
    "aa689c648370",
    "b40ba9a3c58b2a05bbf0d987b21bf8cb"
   ]
  },
  "sec6": {
   "b": [
    "534a4bb402734529f993ac100b4dcd0d"
   ],
   "c": [
    "f993ac100b4dcd0d534a4bb40273452d",
    "0b4dcd0d534a4bb402734529f993ac18"
   ],
   "d": [
    "3a0a77a6c44ed94a5ad3eb3f2bcd1fee",
    "887d409d3171e7aeb1e55195635d0a6e"
   ],
   "e": [
    "f769bcd751044604127672711c6d3441",
    "451e8beca43b"
   ]
  }
 },
 "2": {
  "in1": "fd8eef40df7daf17fd8eef40df7daf17",
  "opc": "53c15671c60a4b731c55b4a441c0bde2",
  "temp": "009a9e0996561525f611667bbf79e226",
  "rotIn1": "e1db5be49ebd12f5ae4fb9311977e464",
  "in1Block": "e141c5ed08eb07d0585edf4aa60e0642",
  "out1Enc": "0e34e569c1e813c3b495a2415f341ea1",
  "f1": "5df5b31807e258b0",
  "f1s": "a8c016e51ef4a343",
  "K": "0396eb317b6d1c36f19c1c84cd6ffd16",
  "RAND": "c00d603103dcee52c4478119494202e8",
  "SQN": "fd8eef40df7d",
  "AMF": "af17",
  "OP": "ff53bade17df5d4e793073ce9d7579fa",
  "sec5": {
   "b": [
    "535bc878505c5e56ea44d2dffeb95fc4"
   ],
   "c": [
    "535bc878505c5e56ea44d2dffeb95fc5",
    "505c5e56ea44d2dffeb95fc4535bc87a"
   ],
   "d": [
    "97b6d5e89978a10dcff39c49d9469d12",
    "0b05658ebc7ac9dfc87196ab6aa778b4"
   ],
   "e": [
    "d3a628ed988620f0",
    "c47783995f72",
    "58c433ff7a7082acd424220f2b67c556"
   ]
  },
  "sec6": {
   "b": [
    "535bc878505c5e56ea44d2dffeb95fc4"
   ],
   "c": [
    "ea44d2dffeb95fc4535bc878505c5e52",
    "feb95fc4535bc878505c5e56ea44d2d7"
   ],
   "d": [
    "72699788ef7a61a82226302cf8357838",
    "63304f01a7cb2601408d9704046ac887"
   ],
   "e": [
    "21a8c1f929702adb3e738488b9f5c5da",
    "30f1197061c1"
   ]
  }
 },
 "3": {
  "in1": "9d0277595ffc725c9d0277595ffc725c",
  "opc": "1006020f0a478bf6b699f15c062e42b3",
  "temp": "5d9bce854decaf0da93d28b7e35f608c",
  "rotIn1": "2b9b860559d230ef8d04755655bbf9aa",
  "in1Block": "76004880143e9fe224395de1b6e49926",
  "out1Enc": "8cadc1e691e8f9772318bafeb52a0197",
  "f1": "9cabc3e99baf7281",
  "f1s": "95814ba2b3044324",
  "K": "fec86ba6eb707ed08905757b1bb44b8f",
  "RAND": "9f7c8d021accf4db213ccff0c7f71a6a",
  "SQN": "9d0277595ffc",
  "AMF": "725c",
  "OP": "dbc59adcb6f9a0ef735477b7fadf8374",
  "sec5": {
   "b": [
    "4d9dcc8a47ab24fb1fa4d9ebe571223f"
   ],
   "c": [
    "4d9dcc8a47ab24fb1fa4d9ebe571223e",
    "47ab24fb1fa4d9ebe571223f4d9dcc88"
   ],
   "d": [
    "234e4fcd192cdf7e368835d00a0f0c61",
    "4dbbb9265eaf783b50fc411a11b4122b"
   ],
   "e": [
    "8011c48c0c214ed2",
    "33484dc2136b",
    "5dbdbb2954e8f3cde665b046179a5098"
   ]
  },
  "sec6": {
   "b": [
    "4d9dcc8a47ab24fb1fa4d9ebe571223f"
   ],
   "c": [
    "1fa4d9ebe571223f4d9dcc8a47ab24ff",
    "e571223f4d9dcc8a47ab24fb1fa4d9e3"
   ],
   "d": [
    "49af2f344d2d8fb5fee9a4938e9c72c8",
    "ceaadf8b86811f3571465e888475bd38"
   ],
   "e": [
    "59a92d3b476a0443487055cf88b2307b",
    "deacdd848cc6"
   ]
  }
 },
 "4": {
  "in1": "0b604a81eca89e090b604a81eca89e09",
  "opc": "a64a507ae1a2a98bb88eb4210135dc87",
  "temp": "db2944cce8e683cd03fff19931a12135",
  "rotIn1": "b3eefea0ed9d428ead2a1afb0d0a3782",
  "in1Block": "68c7ba6c057bc143aed5eb623cab16b7",
  "out1Enc": "d2efd25a2a0ae5c214a2736b97b2c4b0",
  "f1": "74a58220cba84c49",
  "f1s": "ac2cc74a96871837",
  "K": "9e5944aea94b81165c82fbf9f32db751",
  "RAND": "ce83dbc54ac0274a157c17f80d017bd6",
  "SQN": "0b604a81eca8",
  "AMF": "9e09",
  "OP": "223014c5806694c007ca1eeef57f004f",
  "sec5": {
   "b": [
    "7d6314b609442a46bb7145b83094fdb2"
   ],
   "c": [
    "7d6314b609442a46bb7145b83094fdb3",
    "09442a46bb7145b83094fdb27d6314b4"
   ],
   "d": [
    "56f390f0318c02494beb79493decf211",
    "4449bdc976b7dd7e11c5b940b923e8da"
   ],
   "e": [
    "f365cd683cd92e96",
    "f0b9c08ad02e",
    "e203edb3971574f5a94b0d61b816345d"
   ]
  },
  "sec6": {
   "b": [
    "7d6314b609442a46bb7145b83094fdb2"
   ],
   "c": [
    "bb7145b83094fdb27d6314b609442a42",
    "3094fdb27d6314b609442a46bb7145b0"
   ],
   "d": [
    "aa0f74d70b62e84f650db901847a18ec",
    "c6cff8168ec1655338d688d7a64aae30"
   ],
   "e": [
    "0c4524adeac041c4dd830d20854fc46b",
    "6085a86c6f63"
   ]
  }
 },
 "5": {
  "in1": "e880a1b580b69f07e880a1b580b69f07",
  "opc": "dcf07cbd51855290b92a07a9891e523e",
  "temp": "02bffada7137c492c00e8452d8c76eaa",
  "rotIn1": "51aaa61c09a8cd393470dd08d133cd97",
  "in1Block": "53155cc6789f09abf47e595a09f4a33d",
  "out1Enc": "9517f96043e73c6227af7eaabfa56d9c",
  "f1": "49e785dd12626ef2",
  "f1s": "9e85790336bb3fa2",
  "K": "4ab1deb05ca6ceb051fc98e77d026a84",
  "RAND": "74b0cd6031a1c8339b2b6ce2b8c4a186",
  "SQN": "e880a1b580b6",
  "AMF": "9f07",
  "OP": "2d16c5cd1fdf6b22383584e3bef2a8d8",
  "sec5": {
   "b": [
    "de4f866720b29602792483fb51d93c94"
   ],
   "c": [
    "de4f866720b29602792483fb51d93c95",
    "20b29602792483fb51d93c94de4f8665"
   ],
   "d": [
    "ed1166ddc09d1433e14afbb2472b4c40",
    "aaa70ad666b84eb181d9004a578c10c7"
   ],
   "e": [
    "5860fc1bce351e7e",
    "31e11a609118",
    "7657766b373d1c2138f307e3de9242f9"
   ]
  },
  "sec6": {
   "b": [
    "de4f866720b29602792483fb51d93c94"
   ],
   "c": [
    "792483fb51d93c94de4f866720b29606",
    "51d93c94de4f866720b29602792483f3"
   ],
   "d": [
    "c0b295dd891edd39260d4349f992996d",
    "22d529581b2c5255c399f91e11dff7d5"
   ],
   "e": [
    "1c42e960d89b8fa99f2744e0708ccb53",
    "fe2555e54aa9"
   ]
  }
 },
 "6": {
  "in1": "414b982221814464414b982221814464",
  "opc": "3803ef5363b947c6aaa225e58fae3934",
  "temp": "bdf226fecf9ff9961e5c2621b764efb1",
  "rotIn1": "ebe9bdc7ae2f7d5079487771423803a2",
  "in1Block": "561b9b3961b084c667145150f55cec13",
  "out1Enc": "3f8930e7eb9d5d912a864e688e2885c5",
  "f1": "078adfb488241a57",
  "f1s": "80246b8d0186bcf1",
  "K": "6c38a116ac280c454f59332ee35c8c4f",
  "RAND": "ee6466bc96202c5a557abbeff8babf63",
  "SQN": "414b98222181",
  "AMF": "4464",
  "OP": "1ba00a1a7c6700ac8c3ff3e96ad08725",
  "sec5": {
   "b": [
    "85f1c9adac26be50b4fe03c438cad685"
   ],
   "c": [
    "85f1c9adac26be50b4fe03c438cad684",
    "ac26be50b4fe03c438cad68585f1c9af"
   ],
   "d": [
    "7db319c9d3d51ccbbc6a06da8a0e951c",
    "078f9ad49d370ce59054534b519e830f"
   ],
   "e": [
    "16c8233f05a0ac28",
    "45b0f69ab06c",
    "3f8c7587fe8e4b233af676aede30ba3b"
   ]
  },
  "sec6": {
   "b": [
    "85f1c9adac26be50b4fe03c438cad685"
   ],
   "c": [
    "b4fe03c438cad68585f1c9adac26be54",
    "38cad68585f1c9adac26be50b4fe03cc"
   ],
   "d": [
    "9f458392850be6f5d7ebf653e13bee80",
    "2750227872aa1db7919ff0c7b0c849cf"
   ],
   "e": [
    "a7466cc1e6b2a1337d49d3b66e95d7b4",
    "1f53cd2b1113"
   ]
  }
 }
};

export const FIPS197_C1 = { key: '000102030405060708090a0b0c0d0e0f', plaintext: '00112233445566778899aabbccddeeff', ciphertext: '69c4e0d86a7b0430d8cdb78070b4c55a' } as const;

export const RFC9048 = {
  testSet: 19,
  autn: 'bb52e91c747ac3ab2a5c23d15ee351d5',
  res: '28d7b0f2a2ec3de5',
  cases: [
    { network: 'WLAN', ckPrime: '0093962d0dd84aa5684b045c9edffa04', ikPrime: 'ccfc230ca74fcc96c0a5d61164f5a76c' },
    { network: 'HRPD', ckPrime: '3820f0277fa5f77732b1fb1d90c1a0da', ikPrime: 'db94a0ab557ef6c9ab48619ca05b9a9f' },
  ],
} as const;
