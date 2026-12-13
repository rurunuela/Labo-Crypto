#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M4-3 ECIES P-256   (version script, pour le Terminal)
//  Lancer :   xcrun swift M4-3-ecies-p256.swift
//  Même contenu que la page du playground, outils inclus.
// =====================================================================

import Foundation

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

 # Module 4 · 3 — ECIES : l'enveloppe à courbe elliptique d'Apple
 **La question :** peut-on faire une enveloppe hybride avec une clé elliptique, par exemple une clé protégée par la Secure Enclave ?

 **Ce que montre cette page :**
 1. ECIES sur P-256 (`eciesEncryptionCofactorX963SHA256AESGCM`) : une clé **éphémère** P-256, un accord de clé avec la clé publique de Bob, une dérivation (X9.63), puis AES-GCM ;
 2. le contenu de l'enveloppe : la clé publique éphémère (65 octets) ‖ chiffré ‖ tag.

 - Note: Framework **Security**, Mac seulement. Les clés P-256 de la Secure Enclave s'utilisent de la même façon (la clé privée ne quitte jamais la puce).
 */
import Foundation
import Security

var erreur: Unmanaged<CFError>?
let attributs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
let bobPrivee = SecKeyCreateRandomKey(attributs as CFDictionary, &erreur)!
let bobPublique = SecKeyCopyPublicKey(bobPrivee)!

let message = Data("Bonjour labo".utf8)
let enveloppe = SecKeyCreateEncryptedData(bobPublique, .eciesEncryptionCofactorX963SHA256AESGCM, message as CFData, &erreur)! as Data
let ouvert = SecKeyCreateDecryptedData(bobPrivee, .eciesEncryptionCofactorX963SHA256AESGCM, enveloppe as CFData, &erreur)! as Data

afficher("Enveloppe", enveloppe)
afficher("  clé éphémère", enveloppe.prefix(65))
afficher("  chiffré + tag", enveloppe.dropFirst(65))
print("Bob lit :", String(decoding: ouvert, as: UTF8.self))

/*:
 ## ✅ Résultats attendus et explications
 - **Enveloppe** → **93 octets** = 65 (clé publique éphémère P-256, forme non compressée : `04` ‖ x ‖ y) + 12 (message) + 16 (tag). *Pourquoi :* la clé publique éphémère d'Alice voyage avec le message, comme l'`epk` d'un JWE en ECDH-ES. La clé éphémère commence toujours par `04`.
 - **Bob lit** → « Bonjour labo ».

 **À retenir :** même idée que la page M4-1 (accord de clé, dérivation, AES-GCM), mais au format d'Apple. Deux particularités, connues des développeurs qui doivent l'échanger avec d'autres plateformes : la dérivation est X9.63 (pas HKDF), et l'AAD n'est pas utilisé.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
