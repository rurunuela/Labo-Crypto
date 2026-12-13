#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M4-1 X25519 HKDF AES-GCM   (version script, pour le Terminal)
//  Lancer :   xcrun swift M4-1-x25519-hkdf-aes-gcm.swift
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

 # Module 4 · 1 — L'hybride moderne : X25519, HKDF, AES-GCM
 **La question :** Alice veut envoyer `mesures.csv` à Bob, chiffré en AES-GCM. Comment se mettre d'accord sur la clé AES, sans jamais la faire voyager ?

 **Ce que montre cette page :**
 1. l'accord de clé X25519 avec les **clés de test de la RFC 7748** : Alice et Bob calculent le même secret, identique à celui de la norme ;
 2. HKDF transforme ce secret en clé AES-256 : **la même qu'`openssl kdf`** (TP 4) et que l'API `KDF` de Java (atelier 4) ;
 3. Alice chiffre, Bob déchiffre ;
 4. une clé **éphémère** côté Alice : une clé AES neuve par message… que retrouve pourtant le voleur de la clé de Bob ;
 5. des clés éphémères **des deux côtés** : la confidentialité persistante.

 - Important: Les clés privées fixes de la RFC sont publiques : elles servent à vérifier les calculs, jamais à protéger quoi que ce soit.
 */
import CryptoKit
import Foundation

//: ## 1. L'accord de clé, avec les clés de test de la RFC 7748
let alice = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hexa: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
let bob = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hexa: "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
afficher("Clé publique d'Alice", alice.publicKey.rawRepresentation)
afficher("Clé publique de Bob  ", bob.publicKey.rawRepresentation)

// Chacun utilise SA clé privée et la clé PUBLIQUE de l'autre.
let secretAlice = try! alice.sharedSecretFromKeyAgreement(with: bob.publicKey)
let secretBob = try! bob.sharedSecretFromKeyAgreement(with: alice.publicKey)
let octetsSecret = secretAlice.withUnsafeBytes { Data($0) }
afficher("Secret commun (Alice)", octetsSecret)
print("Le même des deux côtés ?", secretAlice == secretBob)
print("Celui de la RFC 7748 ?", octetsSecret.hex == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

//: ## 2. HKDF : du secret à la clé AES-256
//: Le secret n'est pas une clé AES : on le passe dans HKDF, avec un sel et une « info » (l'usage de la clé).
let sel = Data("labo".utf8)
let info = Data("enveloppe".utf8)
let cleAlice = secretAlice.hkdfDerivedSymmetricKey(using: SHA256.self, salt: sel, sharedInfo: info, outputByteCount: 32)
let cleBob = secretBob.hkdfDerivedSymmetricKey(using: SHA256.self, salt: sel, sharedInfo: info, outputByteCount: 32)
let octetsCle = cleAlice.withUnsafeBytes { Data($0) }
afficher("Clé AES-256 dérivée", octetsCle)
print("La même des deux côtés ?", cleAlice == cleBob)
print("Celle d'openssl kdf ?", octetsCle.hex == "ceb9869092838b76e1134f20f86ff117aeea6ffaba072b39e1e9e85a8c0198b4")

//: ## 3. Alice chiffre, Bob déchiffre
let mesures = Data("date;station;temperature\n2026-12-07;Asnieres;6.4\n".utf8)
let boite = try! AES.GCM.seal(mesures, using: cleAlice)
print("Envoyé à Bob :", boite.combined!.count, "octets (nonce, chiffré, tag) + la clé publique d'Alice")
let recu = try! AES.GCM.open(boite, using: cleBob)
print("Bob lit :", String(decoding: recu, as: UTF8.self))

//: ## 4. Une clé éphémère côté Alice seulement
//: Alice tire une paire neuve par message et envoie sa clé publique éphémère, en clair. Bob garde sa paire durable.
//: Plus tard, un voleur dérobe la clé privée **durable** de Bob. Il a aussi enregistré les messages passés.
func cleAES(_ privee: Curve25519.KeyAgreement.PrivateKey, _ publique: Curve25519.KeyAgreement.PublicKey) -> SymmetricKey {
    let secret = try! privee.sharedSecretFromKeyAgreement(with: publique)
    return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: sel, sharedInfo: info, outputByteCount: 32)
}
for message in 1...2 {
    let aliceEphemere = Curve25519.KeyAgreement.PrivateKey()
    let cle = cleAES(aliceEphemere, bob.publicKey)
    let cleDuVoleur = cleAES(bob, aliceEphemere.publicKey)
    print("Message \(message) : clé", cle.withUnsafeBytes { Data($0) }.hex.prefix(16) + "…", "— le voleur la retrouve ?", cle == cleDuVoleur)
}

//: ## 5. Des clés éphémères des deux côtés : la confidentialité persistante
//: Alice et Bob tirent chacun une paire neuve pour la session, puis l'effacent. Le voleur n'a que la clé durable de Bob.
for session in 1...2 {
    let aliceEphemere = Curve25519.KeyAgreement.PrivateKey()
    let bobEphemere = Curve25519.KeyAgreement.PrivateKey()
    let cle = cleAES(aliceEphemere, bobEphemere.publicKey)
    let cleChezBob = cleAES(bobEphemere, aliceEphemere.publicKey)
    let cleDuVoleur = cleAES(bob, aliceEphemere.publicKey)
    print("Session \(session) : même clé des deux côtés ?", cle == cleChezBob, "— le voleur la retrouve ?", cle == cleDuVoleur)
}

/*:
 - Experiment: Changez l'« info » en « signature » : la clé dérivée change complètement. Une même session peut ainsi produire une clé par usage.

 ## ✅ Résultats attendus et explications
 Valeurs de référence : RFC 7748 (§ 6.1) et `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:4a5d…1742 -kdfopt salt:labo -kdfopt info:enveloppe HKDF` (OpenSSL 3).
 - **Clés publiques** → Alice `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a`, Bob `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` (celles de la RFC).
 - **Secret commun** → `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742`, **le même des deux côtés** : true, **celui de la RFC** : true. *Pourquoi :* chacun combine sa clé privée avec la clé publique de l'autre ; le résultat est le même. Aucune clé ne voyage chiffrée.
 - **Clé AES dérivée** → `ceb9869092838b76e1134f20f86ff117aeea6ffaba072b39e1e9e85a8c0198b4` ; identique des deux côtés et à `openssl kdf` : true. *Pourquoi :* HKDF est normalisé (RFC 5869) ; même secret, même sel, même info, même clé.
 - **Envoyé à Bob** → 77 octets : 12 (nonce) + 49 (les deux lignes) + 16 (tag), plus les 32 octets de la clé publique d'Alice.
 - **Bob lit** → les deux lignes de mesures.
 - **Messages 1 et 2** → deux clés **différentes**, mais **le voleur la retrouve : true**. *Pourquoi :* la clé publique éphémère d'Alice voyage en clair ; avec la clé privée durable de Bob, le voleur refait le calcul de Bob. Une clé neuve par message ne suffit pas. C'est le cas de l'enveloppe RSA, d'ECIES et de HPKE en mode de base : tout repose sur la clé durable du destinataire.
 - **Sessions 1 et 2** → même clé des deux côtés : true ; **le voleur la retrouve : false**. *Pourquoi :* le secret dépend des deux clés privées éphémères, effacées après la session. Voler plus tard la clé durable de Bob ne sert à rien pour le passé : c'est la **confidentialité persistante** (*forward secrecy*). TLS 1.3, Signal et WireGuard l'apportent ainsi. La clé durable de Bob sert alors à **signer** sa clé éphémère, pour qu'Alice sache qu'elle parle bien à Bob (module 5).

 ---
 ### Équivalent OpenSSL (TP 4, étape 5)
 ```bash
 openssl pkeyutl -derive -inkey alice.pem -peerkey bob-pub.pem | xxd -p -c 64
 openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:<secret> -kdfopt salt:labo -kdfopt info:enveloppe HKDF
 ```
 ### Équivalent Java (atelier 4, exercice 4)
 ```java
 KDF hkdf = KDF.getInstance("HKDF-SHA256");
 byte[] cle = hkdf.deriveData(HKDFParameterSpec.ofExtract().addIKM(secret)
         .addSalt("labo".getBytes()).thenExpand("enveloppe".getBytes(), 32));
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
