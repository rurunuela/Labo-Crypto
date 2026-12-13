#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M6-2 Hybride X25519 ML-KEM   (version script, pour le Terminal)
//  Lancer :   xcrun swift M6-2-hybride.swift      (macOS 26 ou plus récent)
//  Même contenu que la page du playground, outils inclus.
// =====================================================================

import Foundation

// =====================================================================
//  Outils partagés par toutes les pages du playground.
//  Tout ce qui est ici doit être « public » pour être visible des pages.
// =====================================================================

public extension Sequence where Element == UInt8 {
    /// Les octets en hexadécimal, sans séparateur : "b14c0f…"
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    /// Les octets en hexadécimal, séparés par des espaces : "b1 4c 0f …"
    var hexEspace: String { map { String(format: "%02x", $0) }.joined(separator: " ") }
}

/// Affiche une valeur en hexadécimal avec sa taille.
public func afficher(_ titre: String, _ octets: Data) {
    print("\(titre) (\(octets.count) octets) : \(octets.hex)")
}

/// Un générateur de nombres « aléatoires » à graine fixe (SplitMix64).
/// À NE JAMAIS UTILISER POUR DE LA CRYPTOGRAPHIE : il redonne toujours
/// la même suite. Il sert à montrer ce qu'est un MAUVAIS hasard,
/// comme  new Random(2026)  en Java.
public struct GenerateurPrevisible: RandomNumberGenerator {
    private var etat: UInt64
    public init(graine: UInt64) { etat = graine }
    public mutating func next() -> UInt64 {
        etat &+= 0x9E37_79B9_7F4A_7C15
        var z = etat
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

import Foundation

// =====================================================================
//  Outils des pages M2-4 (CRC) et M2-5 (effet avalanche).
//  Placés ici pour être compilés : les boucles restent rapides
//  dans le playground.
// =====================================================================

public extension Data {
    /// Construit une donnée à partir de son écriture hexadécimale ("d131dd02…").
    init(hexa: String) {
        var octets: [UInt8] = []
        var index = hexa.startIndex
        while index < hexa.endIndex {
            let suivant = hexa.index(index, offsetBy: 2)
            octets.append(UInt8(hexa[index..<suivant], radix: 16)!)
            index = suivant
        }
        self.init(octets)
    }
}

// ---------------------------------------------------------------------
//  CRC-32 standard (celui d'Ethernet, de PNG, de zlib et de
//  java.util.zip.CRC32) : polynôme réfléchi 0xEDB88320,
//  valeur initiale et XOR final 0xFFFFFFFF.
// ---------------------------------------------------------------------

private let tableCRC: [UInt32] = (0..<256).map { n -> UInt32 in
    var c = UInt32(n)
    for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1) }
    return c
}

/// Le CRC-32 d'une donnée.
public func crc32(_ donnees: Data) -> UInt32 {
    var c: UInt32 = 0xFFFF_FFFF
    for octet in donnees { c = tableCRC[Int((c ^ UInt32(octet)) & 0xFF)] ^ (c >> 8) }
    return c ^ 0xFFFF_FFFF
}

/// Le CRC-32 écrit en hexadécimal, sur 8 caractères.
public func crc32Hex(_ donnees: Data) -> String {
    String(format: "%08x", crc32(donnees))
}

/// Cherche deux messages différents de 8 octets, tirés au hasard,
/// qui ont le même CRC-32 (paradoxe des anniversaires).
/// Renvoie les deux messages et le nombre d'essais.
public func chercherCollisionCRC32() -> (Data, Data, Int) {
    var vus: [UInt32: Data] = [:]
    var essais = 0
    var generateur = SystemRandomNumberGenerator()
    while true {
        essais += 1
        let message = Data((0..<8).map { _ in UInt8.random(in: 0...255, using: &generateur) })
        let c = crc32(message)
        if let autre = vus[c], autre != message { return (autre, message, essais) }
        vus[c] = message
    }
}

// ---------------------------------------------------------------------
//  Bits et grilles, pour l'effet avalanche
// ---------------------------------------------------------------------

/// Les bits d'une donnée, du poids fort au poids faible de chaque octet.
public func bits(_ donnees: Data) -> [Bool] {
    donnees.flatMap { octet in (0..<8).map { (octet >> (7 - $0)) & 1 == 1 } }
}

/// Une grille de 16 bits par ligne : ■ pour 1, · pour 0.
public func grilleBits(_ donnees: Data) -> String {
    grille(bits(donnees), un: "■", zero: "·")
}

/// La grille des bits qui diffèrent entre deux données : ● si le bit a changé.
public func grilleDifferences(_ a: Data, _ b: Data) -> String {
    let difference = zip(bits(a), bits(b)).map { $0 != $1 }
    return grille(difference, un: "●", zero: "·")
}

/// Le nombre de bits qui diffèrent entre deux données de même taille.
public func bitsDifferents(_ a: Data, _ b: Data) -> Int {
    zip(a, b).reduce(0) { $0 + ($1.0 ^ $1.1).nonzeroBitCount }
}

/// Une copie de la donnée avec un seul bit inversé, choisi au hasard.
public func inverserUnBitAuHasard(_ donnees: Data) -> Data {
    var copie = donnees
    let position = Int.random(in: 0..<(donnees.count * 8))
    let index = copie.startIndex + position / 8
    copie[index] ^= UInt8(1 << (7 - position % 8))
    return copie
}

private func grille(_ valeurs: [Bool], un: String, zero: String) -> String {
    stride(from: 0, to: valeurs.count, by: 16).map { debut in
        valeurs[debut..<min(debut + 16, valeurs.count)].map { $0 ? un : zero }.joined(separator: " ")
    }.joined(separator: "\n")
}

import Foundation

// =====================================================================
//  Outils et valeurs des pages du module 6 (post-quantique).
//  Les valeurs du kit viennent de kit-tp6, produit par OpenSSL 3.6 :
//  on les retrouve à l'octet près avec CryptoKit, Java et OpenSSL.
// =====================================================================

public enum Kit6 {
    /// La graine de la clé privée ML-KEM-768 de Bob (64 octets, d ‖ z, FIPS 203) : bob-mlkem.pem
    public static let bobMLKEMGraine =
        "369c0051da74d06d02024df5ab52601cd67832e7b73e6daf043a7b650786802e7452070355bbeb944ee80096a6a143d0" +
        "077e0c239dcff3e51d45d2f2bc5c1ee1"

    /// Un secret encapsulé par OpenSSL pour cette clé (1 088 octets) : chiffre-mlkem.bin
    public static let chiffreMLKEM =
        "5b7cdce520e5fbd10085a624e065181e7dba1e0201f659ca172ad76dfb5a9c08ae6a9eea83ac73143f5d3ed68367d8b2" +
        "d8eb8104eae9734e82d6278296d3e5d497cbec9cd46fae1b6d1546cae6b46056a49b64ac0c2c582161805be4e134a24f" +
        "ada383e3afdaa2ddb8aabd1aa1db822fb11345bc149ba28eebc421fbb159799d0d8b2c4c18e17ad1c693909276799e43" +
        "c55ef0e7fb86f58595b2cc33329cbcfce8cea33bf8a4977150c797de8a6f116f5196d57b4de9816095134f4c523079c1" +
        "949cb1ac84d094ee870225eb26abb2c635e61eaac2b9f3c5a0c77c7e05cbaea1e21cd5398d71831ae0cf499ac8d5bfc5" +
        "fc4feeb3774e9cd6d5f5da84cfdd58b31059cff1e894d1fcd64f6327a69b24e600a60e217593696e0c8370683ac1a4fe" +
        "b28cea42c7e4cf5de3c6c599aef37adea7c84847faff91a95f33dee17238df080134fe9ee7b2fff7dbfc035cc20e02af" +
        "2599d2b3a4a62e6505d2d0b7c420f69f8dc6df2b23cc6e8620a27c4a00c80b19f4e2beab30aa775577bee45e8c47df8f" +
        "3c2a8889ac02cff4f64b1362e99248a2657e1dcf7a378179f8359073590a2b506de9b80d5106d4fcb91f32b6974d3f05" +
        "138898a7b6cff2b73bab2b73dd3d8bce74f1095b81d6104545fb557c5b67a42563b37cb325e0d62ea0e977412ca89389" +
        "288ef75f04451583e9e36d9864748763cc8ddd186b638c778064bccce90ed77e7f1a5b630956735fa7bfc999330733f6" +
        "3c80c5b0e40917c3147fd2a0ea65ba48555a390e95880dbb0da2ffe59e78cebd2432b99b28b796f544ab6856c018e77e" +
        "e3b48139470e5c1374b524732a8dcae945bec2bf713afd66648d62e07d030252d2fc0cffa1c0d65b384d9076f500bc6a" +
        "a22ee9624c927c1573d67262f4132a885c8b00684c5491ab4c4de7be29acdd7da711bf0cefdab8c5ef7ab4d2b6342347" +
        "9081d579ccbd8b55df3ebc74ddc1ddbb54cbd263ef91ee7966e331955c0c97c759dc22c0618d77ff17c6278510363441" +
        "f053b47dd80187d3dd005877d2a73cbcbbfe3072bcfd5b99ae8d784eeb8df08ccb5e0ec19c2164a96d50538a86bd8457" +
        "42b6ef2a9338482e3bacca14db4c94cf48f49136d538eb62da85eb81c4c3c82fb9b14ac03c783969dd4724902c0d9b1e" +
        "4b0f6937af1677e8b2e24ed84310c271b4b3130bda189e14569446c05b111000bf84bc467fc7113f40774dc443bd9a4e" +
        "19b7ee8b2e0ac58fdcd130b4953d0d4061098b33ac9e2c2e5d26ec4ae5eac65a7fa2e6cabcd569c5e3c4bead94367d4d" +
        "8f41f809da6710a5579f2c5371badd55ba90fc1bf63a2ffac5a71bdabc23cc814b7cfc85081e883ea4e49632c7d83a70" +
        "0d217c127aec2cced859564c7f6e9e8e108eb3ad5b46405fd5cf16fcb736ba51969d7f2926fcdc10a781c96b4f9d46d8" +
        "d2f52e30dbf1236361f5bb5023840ee72c836e3e491895ef26d1d4fd7f17000f73d44d373c6412340658d1633df6be0c" +
        "04374049e2d5cfb69ccfd24598d4434595e281f2b44974f532f5bff43486b197"

    /// Le secret qu'OpenSSL a obtenu en fabriquant ce chiffré
    public static let secretMLKEMAttendu = "fdd7e5c7896110b3ff4af67231e399269ce67230d9950c1672f9e4f331c7b262"

    /// La clé publique ML-DSA-65 d'Alice (1 952 octets bruts) : alice-mldsa-pub.pem
    public static let aliceMLDSAPublique =
        "419e8c406a68150c810696d466e71cac0410ef746169ad83e4d72638ab98c48a46bb057221ae2dbf9eb31da13c6284d2" +
        "58e7607c2bc67f033b798a9f19d6fdf02a62aa581afa83bdf9f57cd1b0c83523195492463d32da21271883f089955466" +
        "9c1cab31b6eae6644f4abc172059958bc02b66a500fb3671483fb6a375fe7c8788915faf826787ef13226d200f2fc1c9" +
        "f7119380f511715ca177842e11275b3b9c558e14372adb018ab43efa25cde403473bb341bab716b369dd32e61fdfaff6" +
        "14bcbdd397ac610cc1f88fcde4f1ec270609025950f36642b1a524f64b31fdf6665b6181f1dd61f6e0e1a21518d5040e" +
        "88f1a3e51d8dacb1b6f2a736facbf89830dd3002de872ba98926219a8e2cc21046fc5379a62495ac4792a5c8c497f60f" +
        "c94f7062b68c768dfaa5acb9c724993c5fa00f20eb2380c4dfe517ee175f23b41ec316195288c34d2a6397e26cc69389" +
        "0ebd935de5a55841fe4b500bf7db03a6989f2e813eb5702f815376a74f7a24bebb769557d1703a30de8bc534379f1bd0" +
        "7cae720b3cff21b8213037ce522f20d89b4cc6b52028c63952747586a46ed81112233cb9062ffc007059ae4d124db5fc" +
        "7d6b6ba9440d0682a55ee9918cf98400ac010e1e6ca0610ea5ff3b4bfe76b4586b8420228452fc19dfb8fe79f28937fd" +
        "0f22a0168b5c7c3492a5c4c11887e44072e80fc8bbc1c0cad55d558413929ddda102013d35a19797d0e3b927d3269ecd" +
        "8318fe95ac7371a12960c7b8107cbede16c6afa55716b13ba5dcfbb3186d70817cffb9a70001e333a84479c3bdf3d49c" +
        "19d3ba569b482b603fd11bfecb4ecff1924f713b46efff1dd9a0a4a0cfac7f226ab36ddef99576980effc13d2f5f5386" +
        "b20b9118a9adff02d1d9010659d28282d476b3027993842471dba872d6e1cf7499225278edb30c7cb3b4835cb577a0ff" +
        "1717018e485216cdfb5e46d5d84131eaf046a68b01aaca3ae4dd66027cb5dcac1a31c439654332cc71d85e68455adb7b" +
        "16878f60550e87e823a4eaaecbb15175f9caa49c771207f6d1a2e537bf8355831d815180182418bcb38b19e11af04f63" +
        "1e28d776ed55e24db993ccdcf92c48f0a0bd33ff5523567540de722aaad64cd68428dcbbefd10949c47c2aa770e9e182" +
        "003aa7bf32e7f5ef43c5e142dbe7cd1985d0fa7418644286aee6d9f7ab0b8e61bb34178a3c7040fd5cad20a3998e891a" +
        "927afb7995442ca6e90a2a1b293d174d192465449a0b31c535d15b40658463ab6623656ed7e6ef5221c2052cfb106496" +
        "5b7cf4d50b638755e8339ec831ebc3621d1c6e858672cb0969508c393a7db1d82efeee1c3b939f88499d53f0c6d3b65e" +
        "e880c50bfd6c5f680cb06c9fa6e183eb1095c19742bc9df67bc24fd7c0d69f185ef0b82a5facf6aedabce99e5dacbb49" +
        "2eb24068f166e214815ff20ab6ffa40ee6fbbac0c41be267b4cfd1894400f2be2aa6a41c7907b3b60f198120f59c860f" +
        "6b4c826447869440d14b05fa947ce3d74ba1627971604cc11931e3fe43385345f3f7b1a41d0d2d3e40fad6cacb78fa80" +
        "0648bdb163d26f38ff5e726b4003e7c02bfeff4e7b3080893282327b2949b77973b539c99cca1a71963ff954a97a2050" +
        "7bed2e8e27e25f593ea5f65487ed1a6b8bcdff37605fa290c59a87a7526d8f6e7b3168761fc4a0c733d690168a4aa769" +
        "60785688a73faa9d809aadd6f0394278f562ea788de5bbb18f002249e8daef886d7968b055caa51998d9bb5826192b16" +
        "856acc0e88a5c46bf333a4d4624e4f92fab31e0e8ddfcd9aee6ee58f2f2973cabc33ef7188ee58c77cd95a4db1d78746" +
        "224847312b1a433fd2df856f72d932db3e023dc51a35c1306bbf552b1fc004d41cb54b71c8fbbc5ab1ff5a252167174a" +
        "803edbd648868a2a9ac0aef00efaadfce1b621461083f70e4815f416591d3bf8399f74b132c7d646c6eb72399a6d4ba2" +
        "60e86ed329806ceaa320d17354e093b55c9f69bbfbeaadfcbe8c6ef653cd28626d6884f1110e0336add4ec807765de4b" +
        "2eae5d71c63519a344ab87c2cbaa7fa9ad1839d128a3089e4729f2a6a81dfbd00f87793aee6427fa95278a8d6e96b0b9" +
        "7cb08906e550e2006f5139ddd939d23f57870e201ad25db133276b9495119d175cb2e3ced54e0b9b099ce8aa7b3d1eea" +
        "d663e425be655c340f81b0f00d3a269bf9c31fec05d037c802b5fc9031ef4ebec74f4bf5692fe394128bc8cdf6d90595" +
        "155df4284dbdde20bcbfb52f0298f18ffba4b4f167547894c95df206f385d3f71e98dd902f8540de8b6174c29fea653a" +
        "b4abf4f439e012639b0663fe1e6b335ca29b6cfb5230475b117b93a21e4e6e78134ee014908f28ddaf6636f1718cebd8" +
        "3c0a44937bdc88025f7a5b9809654890dd21058623458331c34c44ce09feb45eba4c0bdbdf23a1e145b16553e9a638cf" +
        "806312ccc0ff3ab1c7815db570e6cf6496659d06c9713a9b5671a3955efb69830e69fbaa81a3729e0800b24f056443b2" +
        "7173d0691a4e0bb5ac94a0ff111cc795c08b3e70da240e02cb7d1164cb2285406d01ccb357027b53c2837135be19d20d" +
        "f1827287179db71e90977b9e54cd66b062b2c5d79db3d1f364c34ba2fe81b20f2476fa26b1ab1a6f7f2da1f9acf39f27" +
        "5c48ca66bc9b2ce9cae1e0f9514eb0d6492f894f47d1a6fd97895dd8a3a418418be1bfbc6723999b7135361aa0805052" +
        "153e0eb7e91a39f48b39fbdd3101d0dae3c81fd593f87d84ffd5f449dfd018d5"

    /// Le message et la signature ML-DSA-65 qu'OpenSSL en a faite (3 309 octets) : message.txt, message-mldsa.sig
    public static let message = "Rapport du labo : 42 mesures conformes.\n"
    public static let signatureMLDSA =
        "af242d221b8c1da86a2135ba6e19558cc8f6f84f4326907fdbb239874ac53c4895441ac9c49efa6cbdd358eb90417949" +
        "96aa41c19e03a028f84a28a67e220e87d953beec7b2030186eaa3fc6de3edfbc0d88032bd975e234979992ac46b3b231" +
        "846a390d6eab3a271af4db045cc585e586bd7f764773d0389dced1a5e5ae64cf417b9d2634396237d7440bd87dc1813f" +
        "408fe69d69c9084b3dafc5f305a5a3a57dcd34873076b47ec6f44001be0336a9fcfb0d6aff96f0f357832dc10e320f71" +
        "acc7e000cf74419ab5448c341a1637d1b19a380c0d0ac97cce86caade040efff965695c1b7ab9b252dfff0354b0e885c" +
        "496981c83cbaf2e17a2ab3e890bbb2058d57cfcfabfded9cef61728bbda1290512a627275233b5a85d023d59a1d3777e" +
        "8b763e5ae0b3988c7b72307e3e5380f5fa2daafd53f85cafe739c0637488cea60831c2b2d672b8966c2c65c26db3c7c5" +
        "1e844b9f9d462f1c094719d39a72114a48aa7b2e63e33c184dba00d90f768611b649d35282f0aa204fc06666e475761c" +
        "60a5e9aa3ae5a4f094bdc53088c04182c1afe164eea1e4d2633544285492025503705005cef63832390292e8ce792ce6" +
        "67bd8f252578e15b4614a6301a492340fc2d321d46e36d183336f8ab0c1fd8b5388818f58494e0e362de84ea90343656" +
        "4860fae7474fab98165a5fcaac69c33cd4b4c77d5df98f84cd44943741d447aec5a5a3a68b1c3ca4ce575e079f2a8de4" +
        "958a4e8976dd956e92943184de9181a131ddf6f762ab2244ea629db1848a6c74d941ec50033b7c5af51c599f44d993fd" +
        "cc9baaa790aac8ea95a310aae4026d1dc9cf58517c553712f32bfd745622f473c17ca37d7833847cd4ee5a1fb56f22ff" +
        "c44638c45bd3eb90df7d44206b0adf49ff8ff4669bcc5701649dd2aedff65ff17e819ecd9c543ea4152d99ef674ce88b" +
        "00f9c49bf622c8aae16f758be8a10e5a8c3ba0adf661b48c6248f2a6303f81f4f52d70168360876d90b6824be7f1f4b8" +
        "17f8f03cfcd53bdcfd0dfb828e1fdbb87af13e111e88dc569ca9c427ea5652d63c2ff2ced5f57777e6b2b1b95f384be3" +
        "10329b9bb162d75ef2fcfb95da0f7b5cda8a6e2ca347e22f4bd3e0df6d99dc02fbdea8b0c192e529e8864646f892add7" +
        "dfc609588e5166047b283e880f8e02eaf596ff0532bebd5de98854b5cb32ed323e1ee5eb29686fc295717641435ce372" +
        "8bfcdd1f87504e842f828845017931117ade66a7df8a95d5dcddab6d6f71d37da329f3868dd82910b5d469393eab89a3" +
        "ecdc7ca36223fb695aa4ec90dfe25490ccca55ebe70f03ff4fde48f4de308e642bb907b8ebb785d0e3af987911b2552a" +
        "73b07f5b04057521220dc3b92348a40d866f6626901e4e823db1ba896b7917246b51098c8ae6f2ec05c29ad6f13d7e4d" +
        "49b69e529ce92f3ad562c59cedc035649015530d29cac2d19f0ee6378a355b60147a3890f3ef8182f7bb866f9970dd11" +
        "e332ce7fd0481b2501b10b4ef52ef758d766faba2fcb5bc4c88ede8edbaee368ba0339bec61ded4260277d92dd291d52" +
        "baf74452fa46fd9365019949045d861a6d6f780a92d4e5885a7088e65f7f98093348483517e462ec24733912813326d0" +
        "0ca3be7c8ac26550386a92b100627dc0ca2e2f287a0548f6092a074c7cd86616877831c0dd86fb4dd5bd8986c517d99b" +
        "bfb16f65ff2bf8de262f41560e4b9b6e2819988d7548b25d92214b467a4893103ae0ca75132626650278c9383c66e750" +
        "94cc5a8ef2c8a87bac90d2105f17f87cb8efe63e4ac837b8ae743225ca5ddc59c105236152817efff4b75b905320f906" +
        "ba5cc5b3b24f0cdf8fa7eeedd12701e3e17bfa21a85acaa52b4c4424fdebd03d7b1ec6422c91168bad85e5fca2c4bd59" +
        "b279d091081ea92bdb232913c4ddb9a5a89b3e3f392ec61041742faed42cde892479324fe1842b19768f6013ac262248" +
        "f19e370bb254535e12c9721b4758707b19440e9ba0882498629c7cc6394cae90ea7267a18a639d39a548a6fd3a4dd3c8" +
        "74ea0a9ccc216e46fbd68fa85e41065624c56f6937959dc368a61294aabf940081e1da534525aaff71b8d26bbab982a9" +
        "c26825c5a50f39b96ac42cd39feca8d6e2ad9b162946dbf5167a3e60c971ccd259c3b7c88f2816308de56f0321f0c208" +
        "61d7ac38dbff9ae65938e78d2331aa18c3437eb2e8699d6bcb13665e26e808b60fd7f887573163aeaa75311073a2044f" +
        "9a394e080d39ee9d0e37512eabc1adb0fc263c2a0bad8fdf36b4675bbc7bb3f617e36fe4b33445530b0e14b57eb972c9" +
        "1e8d59b60154a4425ce83971fa647c0c4d1117b1c9bf11efc678e2f2470570d9ae434fcf1af0ad157466acc5b082ed2b" +
        "edb80cbc47d07004cf6239a326a4b0fa02eacc76454abcd7f37413b931fdf362a9291386186e3d82ca37b99c983771d6" +
        "f03e390f9d2673abbe8656b1c9c5cf7f7a17034868d82daed7c4f5adefcc29cc6921d37a14d8f33b912dfdff1a232943" +
        "1d5e0a4a63b83c2d71d56c1e9a33517debed4b307262259488fa6d092917fd96a626896f88d938d6aee955c5da94cbd5" +
        "ececab339207c5df36c5f360e9fb6fcda01f146f5177fea94e1bc81e50b0773bf0fd7f6c5ef83e027506867652901e93" +
        "309a98b51ab59de3558fbd59b6a1f1cd87b6c5fafaee7cc5d36ddf73cf72699f15fd8c5a0dc2588d5f384473e2b08d4b" +
        "f503a7f039ce84709a9da6b1f09ca4a8ebc9a474e14e4c5cf4219fc3fa2d09c3fff38dc247089cadcb41853c2e0e0ab7" +
        "24dbf4bbe1fa2768ac6d7a4f5e5c909128781980fb9887d01adeeca36651e741c3da50183831a64ea4031d527d930d15" +
        "6319c672f052ac1f07f7cee8ce169f9f59cb872a4ab8de84c8ca915bf17e07bb0ba006e410822549e7bd67b9a8ca5671" +
        "1a6fecedce53349496684c32fbdedc711d32a97f32dc1fd7457abce1ea513e09acd97792955ec31a0453c394a0a236d5" +
        "24f8a34d06d1149d973185d576980ccf246c94e2e588da2584def53977b7bbc8fdc3b62ccfdccd9fbcb9f4394c1b6cdd" +
        "00877a518d00dd40ac8b7f2a00d0ecfe503c5723cfa1e4fb42560a896c2acfec30aa5191ce4c082c1a46a24d11507470" +
        "cd1b897511520ef97cdc420744b63bc702c1da83f1c897a8262da291f091fb1bbab1b780808015a0436179a99aa1bdb5" +
        "90740f7568df16c462cc147d5213fab8d0c564ece5fdab25bcceb108c50268bdaf0e94adb70867585a7191cf89820f25" +
        "3c6dde5c8f1d5675e80e9f37fa9770aac365e41bd5f4e1624f5446bce107177d74c2adaecaf1dc92a05a72ba86c8ad28" +
        "3ddf7327dd5c826ca5fd6187acde6160a33949572ec00a8cc75e6fdb885cffe4bca97742a8d7f48edb890c5bd2043b6e" +
        "75ef7bf1db467c5f09b70e7d2fe1aa1aef9213ae5e27eddfae3529865afcad71177ec644652c22e3727deecbf8956200" +
        "c75cffbec34e43ed7ed78225d06c992b92ecc76c3a53ab4af6c1b7748d71d8d644036c7cf0792e5d0f8fff2404ffd145" +
        "7211e7ba2de54b85312e3e24b7bc669d49e5f7ff08fa4772729c69c9edcdb8bed1ac1d704230cf686d0d1b144e9c83b3" +
        "1f9ff6342a8c9319e31fcec67f5f321a058d6d5d11c9a6161c228ff1c319cfe1dc338b89610b698a83f0f10269b557ed" +
        "90ad5c38e3902f100fbd453733e9bffe0517294a5fa1dce4d4ff37f67f138d3283d529ea4620eb455a362ddbb1cc58d6" +
        "c9b80e54a6b8222e4726134897150a48e0e4c17f4c6dfeec2b6832b3efe223117236b4e1fcca56bec65241778230f5ea" +
        "a37a7d74b1e89b4fbd1e68be177e191f92682626e3d346f841be1ae96284dbf0f4a5a13f37574ee3afc988741d4d89fd" +
        "e6529a474d9fa78915e8a947064036f45ea5e4032bb097c68323d066d0566f0330a7e618e25f89ab7ddcd8afb383759a" +
        "9fd10f61516c588b4f7ec4eda4c2cc1df6e6a6d71441641fe6384dfc311db484c4c79d3c4bc126f648eabbeac85e2f9d" +
        "6108e8122dc11c172cb0746fb5bf0d0e57800b53d1eb75ccb0a84683a79d2887d9e90b780e18d4bd237dcfcee6c2df82" +
        "478ddf451cb2689e5ba47f22d30b3369343022ce59b5065fe1e9351f84732ed35b6f89b2145f045f537bec0d63da1b3b" +
        "9b536f8dd880c774607a08e839aee8f533b0bd915bb6301748c457cdfe34eba759f0e64f9c8c7b81ccad14c601f38e70" +
        "60e77e9baabe73190062b0fbfb27721ac76d9a7093fe43c8eaa7686d924e54b126598e41fbc0f63ea14c95889b442460" +
        "32f20559163575fea3d1ac1d1274d256559ce9541dc188f4bf07d954a20ce6d7d99c068efa65ac4f02f15fdc5afaab64" +
        "e85f30d1e0ce4899bdb5cf7407905a592fcc49c1681390c89d8a3b87564e95c891939363e218c03cf794e1a1af21fcba" +
        "92992180deec2020a4c15f9ed26c3f9ec9f40a9068b68773efdc015118cab593b2d1bfa4cb9c4a7f91c811c711459a85" +
        "e8e391fedabccab9c553dd282b0691ff23eb491f28c6ddde9b0c5f2ee7d3a10793e78f431cb9f868437ad0f25cf29534" +
        "95878749083923beb0302364b3ddf2c640d6a1e1d4d9021cbf3cf11aa1eca22b22cefe272a677baef57bbabe1840727a" +
        "bdbebfcae002032a397277f9132a79c1d90000000000000000000000000000000000000000000003090c151c21"

    /// Les clés X25519 de test de la RFC 7748 (§ 6.1), comme au module 4
    public static let aliceX25519Privee = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    public static let bobX25519Publique = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"

    /// La clé hybride attendue : HKDF-SHA256(ML-KEM ‖ X25519, sel « labo », info « hybride »), comme à l'atelier 6
    public static let cleHybrideAttendue = "51171228e3eed6b02a9fe2145a4dab77d0c727bf5ee13e047d3abfed6e220359"
}

// ===================================================================== La page
/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 6 · 2 — L'hybride : X25519 + ML-KEM
 **La question :** comment profiter du post-quantique sans tout miser sur un algorithme jeune ?

 **Ce que montre cette page :**
 1. **l'hybride fait main**, comme à l'atelier Java 6 : secret ML-KEM ‖ secret X25519 → HKDF → une clé AES-256, **la même qu'en Java et qu'`openssl kdf`** ;
 2. **X-Wing**, l'hybride tout fait de CryptoKit, dans HPKE (module 4) : `XWingMLKEM768X25519_SHA256_AES_GCM_256`, la suite recommandée par Apple pour chiffrer vers une clé publique.

 - Note: CryptoKit, macOS 26 ou plus récent.
 */
import CryptoKit
import Foundation

//: ## 1. L'hybride fait main
let alice = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hexa: Kit6.aliceX25519Privee))
let bobPublique = try! Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(hexa: Kit6.bobX25519Publique))
let secretX25519 = try! alice.sharedSecretFromKeyAgreement(with: bobPublique).withUnsafeBytes { Data($0) }
let secretMLKEM = Data(hexa: Kit6.secretMLKEMAttendu)                 // le secret de la page M6-1
afficher("Secret X25519 (RFC 7748)", secretX25519)
afficher("Secret ML-KEM (kit)     ", secretMLKEM)
let entree = secretMLKEM + secretX25519                               // l'ordre de X25519MLKEM768 (RFC 10024)
let cle = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: entree), salt: Data("labo".utf8),
                                 info: Data("hybride".utf8), outputByteCount: 32)
let octetsCle = cle.withUnsafeBytes { Data($0) }
afficher("Clé hybride             ", octetsCle)
print("La même qu'en Java et qu'openssl kdf ?", octetsCle.hex == Kit6.cleHybrideAttendue)

//: ## 2. X-Wing dans HPKE
let bobXWing = try! XWingMLKEM768X25519.PrivateKey.generate()
let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
var expediteur = try! HPKE.Sender(recipientKey: bobXWing.publicKey, ciphersuite: suite, info: Data("labo".utf8))
let chiffre = try! expediteur.seal(Data("Bonjour labo, en post-quantique".utf8))
print("\nClé encapsulée envoyée :", expediteur.encapsulatedKey.count, "octets ; message chiffré :", chiffre.count, "octets")
var destinataire = try! HPKE.Recipient(privateKey: bobXWing, ciphersuite: suite, info: Data("labo".utf8),
                                       encapsulatedKey: expediteur.encapsulatedKey)
print("Bob lit :", String(decoding: try! destinataire.open(chiffre), as: UTF8.self))

/*:
 ## ✅ Résultats attendus et explications
 - **Clé hybride** → `51171228…6e220359`, **la même qu'en Java et qu'`openssl kdf`** → `true`. *Pourquoi :* les deux secrets entrent ensemble dans HKDF ; pour retrouver la clé, il faut **les deux**. Si X25519 tombe demain (ordinateur quantique), le secret ML-KEM protège encore ; si ML-KEM cache une faiblesse (comme SIKE, cassé en 2022), X25519 tient.
 - **X-Wing** → une clé encapsulée de **1 120 octets** (1 088 de ML-KEM + 32 de X25519), un message de 31 + 16 = **47 octets** ; Bob lit « Bonjour labo, en post-quantique ». C'est le HPKE de la page M4-4, avec une clé encapsulée 35 fois plus grosse.

 **À retenir :** l'hybride, c'est **deux algorithmes, une seule clé**. TLS le fait déjà (X25519MLKEM768) ; HPKE avec X-Wing le fait pour chiffrer vers une clé publique.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
