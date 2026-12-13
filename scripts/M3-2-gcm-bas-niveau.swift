#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M3-2 GCM a bas niveau   (version script, pour le Terminal)
//  Lancer :   xcrun swift M3-2-gcm-bas-niveau.swift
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

 # Module 3 · 2 — AES-GCM à bas niveau : nonce, chiffré, tag et AAD
 **La question :** au module 1, on a chiffré en GCM sans ouvrir la boîte. Qu'y a-t-il dedans, octet par octet ? Et que faut-il transmettre pour que Java puisse déchiffrer un message chiffré en Swift ?

 **Ce que montre cette page :**
 1. la forme `combined` de CryptoKit, **découpée à la main** : nonce (12) ‖ chiffré ‖ tag (16) ;
 2. ce que Java attend à la place : le chiffré ‖ tag, avec le nonce **à part** ;
 3. la boîte reconstruite à partir des trois morceaux, puis ouverte ;
 4. un octet modifié, ou un AAD différent : **refus**, aucun clair n'est rendu.

 - Important: Pour obtenir des valeurs reproductibles, cette page **fixe le nonce**. C'est réservé à la démonstration : en vrai, on laisse `seal` tirer un nouveau nonce à chaque message.
 */
import CryptoKit
import Foundation

let cle = SymmetricKey(data: Data(hexa: "000102030405060708090a0b0c0d0e0f"))
let nonceFixe = try! AES.GCM.Nonce(data: Data(hexa: "a0a1a2a3a4a5a6a7a8a9aaab"))
let bonjour = Data("Bonjour labo".utf8)
// L'AAD : des données transmises en clair, mais protégées par le tag.
let aad = Data("station=Asnieres".utf8)

//: ## 1. La forme `combined`, découpée à la main
let boite = try! AES.GCM.seal(bonjour, using: cle, nonce: nonceFixe, authenticating: aad)
let combine = [UInt8](boite.combined!)
afficher("combined", Data(combine))

let nonce = Data(combine[0..<12])
let chiffre = Data(combine[12..<(combine.count - 16)])
let tag = Data(combine[(combine.count - 16)...])
afficher("  nonce  ", nonce)
afficher("  chiffré", chiffre)
afficher("  tag    ", tag)

//: ## 2. Ce que Java attend
//: Java renvoie et attend `chiffré ‖ tag`, et reçoit le nonce à part (`GCMParameterSpec`).
let pourJava = chiffre + tag
afficher("Pour Java (chiffré ‖ tag)", pourJava)
print("Nonce à transmettre à part :", nonce.hex)

//: ## 3. Reconstruire la boîte à partir des trois morceaux
let boiteRecue = try! AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: chiffre, tag: tag)
let clair = try! AES.GCM.open(boiteRecue, using: cle, authenticating: aad)
print("Déchiffré :", String(decoding: clair, as: UTF8.self))

//: ## 4. Un octet modifié, ou un AAD différent
let chiffreAltere = chiffre.enModifiant(position: 0, xor: 0x01)
let boiteAlteree = try! AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: chiffreAltere, tag: tag)
do {
    _ = try AES.GCM.open(boiteAlteree, using: cle, authenticating: aad)
    print("Chiffré modifié : accepté ?!")
} catch {
    print("Chiffré modifié d'un bit : refusé (\(error))")
}
do {
    _ = try AES.GCM.open(boiteRecue, using: cle, authenticating: Data("station=Paris".utf8))
    print("AAD modifié : accepté ?!")
} catch {
    print("AAD modifié : refusé (\(error))")
}

//: ## 5. Sans AAD, qu'est-ce qui change ?
let boiteSansAAD = try! AES.GCM.seal(bonjour, using: cle, nonce: nonceFixe)
afficher("Chiffré sans AAD", boiteSansAAD.ciphertext)
afficher("Tag sans AAD    ", boiteSansAAD.tag)

/*:
 - Experiment: Modifiez un octet du **tag** au lieu du chiffré, ou passez une autre clé : le résultat est le même, un refus.

 ## ✅ Résultats attendus et explications
 Valeurs vérifiées avec Java (`AES/GCM/NoPadding`, JDK 25).
 - **combined** → **40 octets** : `a0a1a2a3a4a5a6a7a8a9aaab` `e8e956d111fc412ae619d76f` `38853d945334671bea106d2fae057a3d`. *Pourquoi :* nonce (12) + chiffré (12, la taille du message) + tag (16).
 - **Pour Java** → **28 octets** : `e8e956d111fc412ae619d76f38853d945334671bea106d2fae057a3d`. C'est exactement ce que renvoie `doFinal` en Java avec le même nonce et le même AAD. *Pourquoi :* les deux suivent la même norme ; seule la **mise en forme** diffère. C'est l'exercice 3 de l'atelier : découper le `combined` de Swift pour le donner à Java.
 - **Déchiffré** → « Bonjour labo ».
 - **Chiffré modifié** et **AAD modifié** → **refusé** (`authenticationFailure`). *Pourquoi :* le tag couvre le chiffré **et** l'AAD. Il est vérifié **avant** de rendre le moindre octet de clair. À comparer avec CTR (page M3-1), qui acceptait tout.
 - **Sans AAD** → le chiffré est **le même** (`e8e956d1…`), seul le tag change (`ae1cbac3…`). *Pourquoi :* l'AAD n'est pas chiffré ; il n'entre que dans le calcul du tag.

 **À retenir :** pour déchiffrer, Bob a besoin de la clé (transmise à part, module 4), du nonce, du chiffré, du tag, et de l'AAD s'il y en a un. Les noms et l'ordre changent selon les outils : Java appelle le nonce `iv` dans `GCMParameterSpec`.

 ---
 ### Équivalent Java (atelier 3, exercice 3)
 ```java
 byte[] recu = HexFormat.of().parseHex(combinedSwift);
 byte[] nonce = Arrays.copyOfRange(recu, 0, 12);
 byte[] chiffreEtTag = Arrays.copyOfRange(recu, 12, recu.length);
 Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
 gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cle, "AES"), new GCMParameterSpec(128, nonce));
 gcm.updateAAD("station=Asnieres".getBytes(StandardCharsets.UTF_8));
 byte[] clair = gcm.doFinal(chiffreEtTag);
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
