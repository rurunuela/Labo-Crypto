#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M2-5 Effet avalanche   (version script, pour le Terminal)
//  Lancer :   xcrun swift M2-5-effet-avalanche.swift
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

 # Module 2 · 5 — L'effet avalanche
 **La question :** je change **un seul bit** du message. Combien de bits de l'empreinte SHA-256 changent ?

 **Ce que montre cette page :** les empreintes de « Bonjour labo » et de « Bonjour Labo » en grilles de 256 bits, la grille des bits qui ont changé, puis dix tirages au hasard.

 - Note: « l » s'écrit `0110 1100` et « L » `0100 1100` en binaire : les deux messages ne diffèrent que **d'un seul bit**.
 */
import CryptoKit
import Foundation

//: ## 1. Deux messages, un bit d'écart
let a = Data("Bonjour labo".utf8)
let b = Data("Bonjour Labo".utf8)
print("Bits différents entre les deux messages :", bitsDifferents(a, b))

//: ## 2. Leurs empreintes, en grilles de 16 × 16 bits
let empreinteA = Data(SHA256.hash(data: a))
let empreinteB = Data(SHA256.hash(data: b))
print("SHA-256(« Bonjour labo »)\n" + grilleBits(empreinteA) + "\n")
print("SHA-256(« Bonjour Labo »)\n" + grilleBits(empreinteB) + "\n")

//: ## 3. Les bits qui ont changé
print("Bits qui diffèrent (●)\n" + grilleDifferences(empreinteA, empreinteB) + "\n")
let changes = bitsDifferents(empreinteA, empreinteB)
print("\(changes) bits sur 256 ont changé, soit \(changes * 100 / 256) %")

//: ## 4. Dix tirages : on inverse un bit au hasard dans « Bonjour labo »
var historique: [Int] = []
for _ in 1...10 {
    let modifie = inverserUnBitAuHasard(a)
    let empreinteModifiee = Data(SHA256.hash(data: modifie))
    historique.append(bitsDifferents(empreinteA, empreinteModifiee))
}
print("Bits changés à chaque tirage :", historique)
print("Moyenne :", historique.reduce(0, +) / historique.count)

/*:
 - Experiment: Remplacez SHA-256 par `Insecure.MD5` dans la partie 4 (et 256 par 128). La moyenne tourne autour de 64 : la moitié, là aussi. L'effet avalanche ne suffit pas à rendre MD5 sûr.

 ## ✅ Résultats attendus et explications
 - **Bits différents entre les messages** → **1**.
 - **Bits changés dans l'empreinte** → **131 sur 256** (51 %). *Pourquoi :* une bonne fonction de hachage mélange tellement les bits qu'un seul bit d'entrée modifié change chaque bit de sortie avec une chance sur deux.
 - **Les dix tirages** → des valeurs entre 110 et 145 environ, et une moyenne proche de **128**.

 **À retenir**
 - Deux messages presque identiques ont des empreintes **sans aucun rapport**. On ne peut rien deviner du message à partir de l'empreinte, ni rapprocher deux empreintes « voisines ».
 - Même résultat que l'exercice 2 de l'atelier Java : 131.

 ---
 ### Équivalent Java (exercice 2 de l'atelier)
 ```java
 int n = 0;
 for (int i = 0; i < 32; i++) n += Integer.bitCount((a[i] ^ b[i]) & 0xFF);
 IO.println(n + " bits sur 256");   // 131
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
