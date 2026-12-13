#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M3-5 Mot de passe vers cle   (version script, pour le Terminal)
//  Lancer :   xcrun swift M3-5-mot-de-passe-vers-cle.swift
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
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 3 · 5 — D'un mot de passe à une clé : PBKDF2
 **La question :** une clé AES fait 16 ou 32 octets aléatoires. Un mot de passe, lui, a une longueur quelconque et peu de hasard. Comment passer de l'un à l'autre ?

 **Ce que montre cette page :**
 1. **PBKDF2 écrit à la main**, en quelques lignes, avec le HMAC du module 2 (CryptoKit ne propose pas PBKDF2) ;
 2. **la même clé et le même IV qu'OpenSSL** (`openssl enc -pbkdf2 -P`, TP 3) ;
 3. le même calcul par CommonCrypto, le code natif d'Apple, et la différence de vitesse ;
 4. le **sel** : un sel différent donne une clé totalement différente ;
 5. le **coût** : 1 itération contre 600 000.

 - Note: La dérivation **n'augmente pas le hasard** du mot de passe. Elle rend chaque essai de l'attaquant plus coûteux. Un mot de passe faible reste faible.
 */
import Foundation

let motDePasse = "labo"
let sel = Data(hexa: "0011223344556677")
let iterations = 600_000

//: ## 1 et 2. PBKDF2 fait main, comparé à OpenSSL
//: 48 octets : les 32 premiers forment la clé AES-256, les 16 suivants l'IV (comme `openssl enc -aes-256-cbc -pbkdf2`).
let (derive, dureeFaitMain) = chronometrer { pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: iterations, longueur: 48) }
let cleDerivee = derive.prefix(32)
let ivDerive = derive.suffix(16)
print("Clé :", cleDerivee.hex)
print("IV  :", ivDerive.hex)
print("Durée (fait main) :", String(format: "%.2f", dureeFaitMain), "s")

let cleOpenSSL = "a511029b9fbb3702d0d2f3b910f579824945715fe01bfd3b9ea96cc58259648f"
let ivOpenSSL = "a7beea01be9e62a729d47109e63860a4"
print("Identique à OpenSSL ?", cleDerivee.hex == cleOpenSSL && ivDerive.hex == ivOpenSSL)

//: ## 3. Le même calcul par CommonCrypto
#if canImport(CommonCrypto)
let (deriveApple, dureeApple) = chronometrer { pbkdf2CommonCrypto(motDePasse: motDePasse, sel: sel, iterations: iterations, longueur: 48) }
print("CommonCrypto, identique ?", deriveApple == derive)
print("Durée (CommonCrypto) :", String(format: "%.2f", dureeApple), "s")
#endif

//: ## 4. Le sel change, tout change
//: Ici, 1 000 itérations suffisent pour comparer, et la page reste rapide.
let autreSel = Data(hexa: "0011223344556678")
let cleSel77 = pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: 1_000, longueur: 32)
let cleSel78 = pbkdf2FaitMain(motDePasse: motDePasse, sel: autreSel, iterations: 1_000, longueur: 32)
print("Même mot de passe, sel …77 :", cleSel77.hex)
print("Même mot de passe, sel …78 :", cleSel78.hex)

//: ## 5. Le coût d'un essai pour l'attaquant
let (_, duree1) = chronometrer { pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: 1, longueur: 32) }
print("1 itération :", String(format: "%.6f", duree1), "s par essai")
print("600 000 itérations :", String(format: "%.2f", dureeFaitMain), "s par essai")

/*:
 - Experiment: Passez `iterations` à 2 048 (la valeur par défaut d'`openssl pkey` pour une clé privée exportée avec un mot de passe, vérifiée avec OpenSSL 3.0) : le calcul devient environ 300 fois plus rapide… pour vous comme pour l'attaquant.

 ## ✅ Résultats attendus et explications
 Valeurs de référence : `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -S 0011223344556677 -pass pass:labo -P` (OpenSSL 3).
 - **Clé** → `a511029b9fbb3702d0d2f3b910f579824945715fe01bfd3b9ea96cc58259648f`
 - **IV** → `a7beea01be9e62a729d47109e63860a4`
 - **Identique à OpenSSL ?** → **true**. *Pourquoi :* PBKDF2 est normalisé (RFC 8018) ; quelques lignes de HMAC suffisent à le réécrire, et tous les outils tombent d'accord. C'est aussi l'exercice 4 de l'atelier, en Java.
 - **CommonCrypto, identique ?** → **true**, et nettement plus rapide. *Pourquoi :* même algorithme, mais du code natif optimisé. L'attaquant, lui, utilise des cartes graphiques : c'est pourquoi on règle le nombre d'itérations aussi haut que le supporte l'utilisateur.
 - **Sel …77 et sel …78** (1 000 itérations) → `edebc8c4…` et `878d4643…` : deux clés **sans rapport**. *Pourquoi :* le sel entre dans chaque calcul. Deux personnes qui ont le même mot de passe n'ont pas la même clé, et les tables précalculées ne servent à rien.
 - **Le coût** → une itération prend quelques microsecondes ; 600 000 itérations prennent de l'ordre de la seconde (quelques secondes pour la version faite main dans le playground). Chaque mot de passe essayé par l'attaquant coûte autant.

 **À remarquer :** avec `-aes-128-cbc`, OpenSSL ne garde que 32 octets : la clé AES-128 est `a511029b…f57982` (le début de la même suite) et l'IV `4945715f…59648f`. La dérivation produit une suite d'octets ; l'outil la découpe selon ses besoins.

 **Aujourd'hui :** l'OWASP recommande Argon2id en premier choix (il exige aussi de la mémoire, ce qui gêne les cartes graphiques), ou PBKDF2-HMAC-SHA256 avec 600 000 itérations quand la conformité FIPS est exigée.

 ---
 ### Équivalent Java (atelier 3, exercice 4)
 ```java
 SecretKeyFactory pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
 PBEKeySpec spec = new PBEKeySpec("labo".toCharArray(), sel, 600_000, 48 * 8);
 byte[] derive = pbkdf2.generateSecret(spec).getEncoded();   // 32 octets de clé, puis 16 d'IV
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
