#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M3-1 Les modes ECB CBC CTR   (version script, pour le Terminal)
//  Lancer :   xcrun swift M3-1-modes-ecb-cbc-ctr.swift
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
import CryptoKit
#if canImport(CommonCrypto)
import CommonCrypto
#endif

// =====================================================================
//  Outils des pages du module 3 (AES en profondeur).
//  Placés ici pour être compilés : la dérivation de clé (600 000
//  calculs HMAC) reste ainsi rapide dans le playground.
// =====================================================================

public extension Data {
    /// Découpe la donnée en blocs de 16 octets, écrits en hexadécimal
    /// et séparés par une barre : "59bb…9fbf | 59bb…9fbf | 954f…4899".
    var blocs16: String {
        stride(from: 0, to: count, by: 16).map { debut in
            self[(startIndex + debut)..<(startIndex + Swift.min(debut + 16, count))].hex
        }.joined(separator: " | ")
    }

    /// Une copie de la donnée où l'octet n° `position` est modifié par un XOR.
    func enModifiant(position: Int, xor masque: UInt8) -> Data {
        var copie = self
        copie[copie.startIndex + position] ^= masque
        return copie
    }
}

/// Le XOR octet par octet de deux données (sur la longueur de la plus courte).
public func xor(_ a: Data, _ b: Data) -> Data {
    Data(zip(a, b).map { $0 ^ $1 })
}

// ---------------------------------------------------------------------
//  PBKDF2-HMAC-SHA256, écrit à la main avec le HMAC de CryptoKit
//  (CryptoKit ne propose que HKDF). Algorithme de la RFC 8018 :
//  pour chaque bloc i de 32 octets,
//     U1 = HMAC(mot de passe, sel ‖ i)
//     U2 = HMAC(mot de passe, U1) … jusqu'à U_iterations
//     bloc i = U1 ⊕ U2 ⊕ … ⊕ U_iterations
// ---------------------------------------------------------------------

/// Dérive `longueur` octets d'un mot de passe, avec PBKDF2-HMAC-SHA256.
public func pbkdf2FaitMain(motDePasse: String, sel: Data, iterations: Int, longueur: Int) -> Data {
    let cle = SymmetricKey(data: Data(motDePasse.utf8))
    var resultat = Data()
    var numeroBloc: UInt32 = 1
    while resultat.count < longueur {
        var entree = sel
        entree.append(contentsOf: withUnsafeBytes(of: numeroBloc.bigEndian) { Array($0) })
        // Le HMAC « préparé » avec la clé, copié à chaque calcul : on évite
        // de retraiter le mot de passe 600 000 fois.
        let hmacPrepare = HMAC<SHA256>(key: cle)
        var calcul = hmacPrepare
        calcul.update(data: entree)
        var u = Array(calcul.finalize())
        var bloc = u
        if iterations > 1 {
            for _ in 2...iterations {
                calcul = hmacPrepare
                calcul.update(data: u)
                u = Array(calcul.finalize())
                for j in 0..<bloc.count { bloc[j] ^= u[j] }
            }
        }
        resultat.append(contentsOf: bloc)
        numeroBloc += 1
    }
    return resultat.prefix(longueur)
}

/// Mesure la durée d'un calcul, en secondes.
public func chronometrer<T>(_ calcul: () -> T) -> (T, Double) {
    let debut = Date()
    let valeur = calcul()
    return (valeur, Date().timeIntervalSince(debut))
}

#if canImport(CommonCrypto)
// ---------------------------------------------------------------------
//  CommonCrypto (Apple) : les modes que CryptoKit ne propose pas.
//  Sur Mac et iPhone seulement.
// ---------------------------------------------------------------------

/// Les modes d'AES proposés par CommonCrypto et utilisés dans les pages.
public enum ModeAES: String {
    case ecb = "ECB", cbc = "CBC", ctr = "CTR"
}

/// Chiffre ou déchiffre avec AES dans le mode demandé, via CommonCrypto.
/// - `remplissage` : true pour le padding PKCS#7 (ECB et CBC) ;
///   false pour le voir apparaître au déchiffrement, ou pour CTR.
/// Renvoie nil en cas d'erreur.
public func aesCommonCrypto(_ mode: ModeAES, chiffrer: Bool, cle: Data, iv: Data?,
                            donnees: Data, remplissage: Bool) -> Data? {
    let modeCC: CCMode
    switch mode {
    case .ecb: modeCC = CCMode(kCCModeECB)
    case .cbc: modeCC = CCMode(kCCModeCBC)
    case .ctr: modeCC = CCMode(kCCModeCTR)
    }
    let operation = CCOperation(chiffrer ? kCCEncrypt : kCCDecrypt)
    let padding = CCPadding(remplissage ? ccPKCS7Padding : ccNoPadding)
    let options = CCModeOptions(mode == .ctr ? kCCModeOptionCTR_BE : 0)

    var cryptor: CCCryptorRef?
    // En ECB, l'IV est ignoré : on passe 16 octets nuls.
    let ivOctets = iv.map { Array($0) } ?? [UInt8](repeating: 0, count: 16)
    let cleOctets = Array(cle)
    let statutCreation = CCCryptorCreateWithMode(operation, modeCC, CCAlgorithm(kCCAlgorithmAES), padding,
                                                 ivOctets, cleOctets, cleOctets.count,
                                                 nil, 0, 0, options, &cryptor)
    guard statutCreation == CCCryptorStatus(kCCSuccess), let cryptor else { return nil }
    defer { CCCryptorRelease(cryptor) }

    let entree = Array(donnees)
    var sortie = [UInt8](repeating: 0, count: entree.count + kCCBlockSizeAES128)
    var ecrits = 0
    guard CCCryptorUpdate(cryptor, entree, entree.count, &sortie, sortie.count, &ecrits)
            == CCCryptorStatus(kCCSuccess) else { return nil }
    var total = ecrits
    var finaux = 0
    let reste = sortie.count - total
    let statutFinal = sortie.withUnsafeMutableBytes { tampon in
        CCCryptorFinal(cryptor, tampon.baseAddress! + total, reste, &finaux)
    }
    guard statutFinal == CCCryptorStatus(kCCSuccess) else { return nil }
    total += finaux
    return Data(sortie.prefix(total))
}

/// PBKDF2-HMAC-SHA256 par CommonCrypto (le code natif d'Apple).
public func pbkdf2CommonCrypto(motDePasse: String, sel: Data, iterations: Int, longueur: Int) -> Data? {
    let mdp = Array(motDePasse.utf8).map { CChar(bitPattern: $0) }
    let selOctets = Array(sel)
    var sortie = [UInt8](repeating: 0, count: longueur)
    let statut = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), mdp, mdp.count,
                                      selOctets, selOctets.count,
                                      CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                                      &sortie, longueur)
    return statut == Int32(kCCSuccess) ? Data(sortie) : nil
}
#endif

// ===================== La page =====================
/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 3 · 1 — Les modes ECB, CBC et CTR, vus à bas niveau
 **La question :** AES chiffre un bloc de 16 octets. Comment chiffre-t-on un message qui n'en fait pas exactement 16, ou qui en fait des milliers ?

 **Ce que montre cette page :**
 1. le même message chiffré en ECB, CBC et CTR, avec **la même clé et le même IV que le TP 3** : on obtient **le même hexadécimal qu'OpenSSL** ;
 2. le **padding** révélé, en déchiffrant sans le retirer ;
 3. deux blocs identiques en clair : **identiques en ECB**, différents en CBC et en CTR ;
 4. la **malléabilité de CTR** : « 6.4 » devient « 9.4 » sans connaître la clé.

 - Note: CryptoKit ne propose **que des modes authentifiés** (AES-GCM et ChaCha20-Poly1305). Pour ECB, CBC et CTR, cette page utilise **CommonCrypto**, l'ancienne bibliothèque d'Apple (fonctions dans `Sources/Module3.swift`). Elle ne s'exécute que sur Mac.
 */
import Foundation

// Les valeurs du TP 3 : une clé AES-128 et un IV, donnés en hexadécimal.
let cle = Data(hexa: "000102030405060708090a0b0c0d0e0f")
let iv = Data(hexa: "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
let bonjour = Data("Bonjour labo".utf8)

//: ## 1. Le même message dans trois modes
let ecb = aesCommonCrypto(.ecb, chiffrer: true, cle: cle, iv: nil, donnees: bonjour, remplissage: true)!
let cbc = aesCommonCrypto(.cbc, chiffrer: true, cle: cle, iv: iv, donnees: bonjour, remplissage: true)!
let ctr = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: bonjour, remplissage: false)!
print("Clair « Bonjour labo » :", bonjour.count, "octets")
afficher("ECB", ecb)
afficher("CBC", cbc)
afficher("CTR", ctr)

//: ## 2. Le padding révélé
//: On déchiffre le CBC **sans retirer le padding** : les octets ajoutés apparaissent.
let clairAvecPadding = aesCommonCrypto(.cbc, chiffrer: false, cle: cle, iv: iv, donnees: cbc, remplissage: false)!
print("CBC déchiffré, padding compris :", clairAvecPadding.hexEspace)

//: ## 3. Deux blocs identiques en clair
let deuxBlocs = Data("Bloc identique !Bloc identique !".utf8)
let ecbBlocs = aesCommonCrypto(.ecb, chiffrer: true, cle: cle, iv: nil, donnees: deuxBlocs, remplissage: true)!
let cbcBlocs = aesCommonCrypto(.cbc, chiffrer: true, cle: cle, iv: iv, donnees: deuxBlocs, remplissage: true)!
let ctrBlocs = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: deuxBlocs, remplissage: false)!
print("Clair :", deuxBlocs.blocs16)
print("ECB   :", ecbBlocs.blocs16)
print("CBC   :", cbcBlocs.blocs16)
print("CTR   :", ctrBlocs.blocs16)

//: ## 4. CTR : chiffré, mais pas protégé
//: L'attaquant ne connaît pas la clé. Il sait seulement que l'octet n° 20 est le « 6 » de la température.
let mesure = Data("2026-12-07;Asnieres;6.4".utf8)
let mesureChiffree = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: mesure, remplissage: false)!
// « 6 » (0x36) XOR « 9 » (0x39) = 0x0f : on applique ce masque sur le chiffré.
let chiffreModifie = mesureChiffree.enModifiant(position: 20, xor: 0x36 ^ 0x39)
let mesureRecue = aesCommonCrypto(.ctr, chiffrer: false, cle: cle, iv: iv, donnees: chiffreModifie, remplissage: false)!
print("Envoyé :", String(decoding: mesure, as: UTF8.self))
print("Reçu   :", String(decoding: mesureRecue, as: UTF8.self))

/*:
 - Experiment: Remplacez « Bonjour labo » par « Bonjour labo !!! » (16 octets) : en ECB et en CBC, un bloc entier de padding s'ajoute (32 octets en tout).

 ## ✅ Résultats attendus et explications
 Valeurs vérifiées avec OpenSSL 3 (`openssl enc -aes-128-… -K … -iv …`).
 - **ECB** → 16 octets : `b45e565b55b24fb9755e2b694768a8da`. *Pourquoi :* 12 octets de message, complétés à un bloc de 16. Pas d'IV.
 - **CBC** → 16 octets : `7e81c72ffe5d3c3eb9029ed15216de56`. *Pourquoi :* même padding, mais le bloc est d'abord mélangé à l'IV.
 - **CTR** → **12 octets** : `24c8a9825b274368fb30bc68`. *Pourquoi :* CTR transforme AES en flot : pas de padding, le chiffré a la taille du clair.
 - **Le padding** → `42 6f 6e 6a 6f 75 72 20 6c 61 62 6f 04 04 04 04`. *Pourquoi :* il manquait 4 octets, on ajoute quatre fois `04` (padding PKCS#7).
 - **ECB, deux blocs identiques** → `59bb495d…9fbf | 59bb495d…9fbf | 954f64f2…4899`. *Pourquoi :* même bloc en clair, même bloc chiffré : c'est le pingouin. Le troisième bloc est un bloc entier de padding (16 fois `10`).
 - **CBC et CTR** → trois blocs (CBC) ou deux blocs (CTR) **tous différents**.
 - **CTR modifié** → reçu « 2026-12-07;Asnieres;**9.4** », sans aucune erreur. *Pourquoi :* en CTR, chiffré = clair XOR flot. Changer un bit du chiffré change le même bit du clair. Le chiffrement seul ne garantit pas l'intégrité : d'où GCM (page suivante).

 **À remarquer :** le CTR de « Bonjour labo » commence par `24c8a9…` et celui de « Bloc identique ! » par `24cba8…`. Même clé, même IV, donc même flot : les deux messages commencent par « Bo », et leurs chiffrés aussi. C'est l'amorce du problème du nonce réutilisé (page M3-3).

 ---
 ### Équivalent OpenSSL (TP 3)
 ```bash
 printf 'Bonjour labo' | openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff | xxd
 ```
 ### Équivalent Java (atelier 3, exercice 2)
 ```java
 Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
 cbc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cle, "AES"), new IvParameterSpec(iv));
 byte[] chiffre = cbc.doFinal("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
