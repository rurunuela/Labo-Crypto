#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M2-4 Le CRC ne protege pas   (version script, pour le Terminal)
//  Lancer :   xcrun swift M2-4-crc-ne-protege-pas.swift
//  Même contenu que la page du playground, outils inclus.
// =====================================================================

import Foundation
import CryptoKit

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

// =====================================================================
//  Contenu de la page
// =====================================================================
/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 4 — Le CRC ne protège pas contre un attaquant
 **La question :** un CRC détecte très bien les erreurs de transmission. Protège-t-il aussi contre une modification volontaire ?

 **Ce que montre cette page :**
 1. le CRC-32 de « Bonjour labo », le même qu'en Java et qu'avec zlib ;
 2. un attaquant modifie un ordre de virement et **recalcule simplement le CRC** : la vérification passe ;
 3. deux messages différents qui ont le même CRC-32, trouvés **en moins d'une seconde**, par simple tirage au hasard.

 - Important: Le CRC est fait pour les **accidents**. Il n'a pas de clé, et ses 32 bits ne résistent pas au paradoxe des anniversaires.
 */
import CryptoKit
import Foundation

//: ## 1. Le CRC-32, le même partout
let bonjour = Data("Bonjour labo".utf8)
print("CRC-32(« Bonjour labo ») =", crc32Hex(bonjour))

//: ## 2. L'attaquant modifie le message, puis recalcule le CRC
let ordre = Data("Virement de 100 euros vers le compte de Bob".utf8)
let crcEnvoye = crc32(ordre)
print("Ordre envoyé :", String(decoding: ordre, as: UTF8.self), "· CRC", crc32Hex(ordre))

let ordreModifie = Data("Virement de 900 euros vers le compte de Eve".utf8)
let crcRecalcule = crc32(ordreModifie)                // aucune clé n'est nécessaire
print("Ordre reçu :  ", String(decoding: ordreModifie, as: UTF8.self), "· CRC", crc32Hex(ordreModifie))

let detecteAvecCRCOrigine = crc32(ordreModifie) != crcEnvoye
print("Avec le CRC d'origine, la modification serait détectée ?", detecteAvecCRCOrigine)
let verificationRecepteur = crc32(ordreModifie) == crcRecalcule
print("Avec le CRC recalculé par l'attaquant, le récepteur trouve tout correct ?", verificationRecepteur)

//: ## 3. Une collision CRC-32, par tirage au hasard
let debut = Date()
let (collision1, collision2, essais) = chercherCollisionCRC32()
let duree = Date().timeIntervalSince(debut)
afficher("Message 1", collision1)
afficher("Message 2", collision2)
print("CRC-32 :", crc32Hex(collision1), "et", crc32Hex(collision2))
print("Trouvé en", essais, "essais et", String(format: "%.2f", duree), "seconde(s)")

/*:
 - Experiment: Relancez la page plusieurs fois. Le nombre d'essais varie, mais il tourne autour de **77 000** (souvent entre 30 000 et 150 000).

 ## ✅ Résultats attendus et explications
 - **CRC-32(« Bonjour labo »)** → `e051e012`. *Pourquoi :* c'est le CRC-32 standard, le même que `java.util.zip.CRC32` et zlib (et `cksum -a crc32b` avec coreutils 9.6 ou plus).
 - **Avec le CRC d'origine, détectée ?** → **true**. *Pourquoi :* contre une erreur, ou si personne ne touche au CRC, il fait très bien son travail.
 - **Avec le CRC recalculé, tout correct ?** → **true**. *Pourquoi :* le CRC n'a pas de clé. L'attaquant recalcule le CRC du message modifié et l'envoie avec : rien ne trahit la modification.
 - **La collision** → deux messages de 8 octets différents, avec le même CRC-32, en général en **moins d'une seconde**. *Pourquoi :* il n'y a que 2³² valeurs de CRC possibles ; par le paradoxe des anniversaires, une collision apparaît après environ 2¹⁶ essais, soit quelques dizaines de milliers.
 - **Avec SHA-256**, il faudrait environ 2¹²⁸ essais : hors de portée de toutes les machines de la planète.

 **À retenir**
 - Contre une erreur : un CRC suffit. Contre un attaquant : il faut une clé (HMAC) ou une signature.
 - Le WEP, le Wi-Fi des débuts, protégeait ses paquets avec un CRC-32. On sait comment ça s'est terminé.

 ---
 ### Équivalent Java (bonus de l'atelier 2)
 ```java
 CRC32 crc = new CRC32();
 crc.update("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 IO.println(Long.toHexString(crc.getValue()));   // e051e012
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
