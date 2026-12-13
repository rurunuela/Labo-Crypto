#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M2-3 Meme MD5   (version script, pour le Terminal)
//  Lancer :   xcrun swift M2-3-meme-md5.swift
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

 # Module 2 · 3 — Deux messages différents, même empreinte MD5
 **La question :** une fonction de hachage est censée rendre impossible de trouver deux messages qui ont la même empreinte (une **collision**). Est-ce encore vrai pour MD5 ?

 **Ce que montre cette page :** deux messages de 128 octets, publiés en 2005 par Xiaoyun Wang et Hongbo Yu. Ils ne diffèrent que de quelques octets… et ont exactement la même empreinte MD5.

 - Important: C'est exactement ce type de collision qui a permis de fabriquer le **faux certificat d'autorité de 2008**. Une signature porte sur une empreinte : si deux documents ont la même empreinte, la signature de l'un vaut pour l'autre.
 */
import CryptoKit
import Foundation

//: ## 1. Les deux messages (128 octets chacun)
let messageA = Data(hexa: "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f8955ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5bd8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70")
let messageB = Data(hexa: "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f8955ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5bd8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70")

print("Les deux messages sont différents ?", messageA != messageB)
let positions = (0..<messageA.count).filter { messageA[$0] != messageB[$0] }
print("Octets qui diffèrent :", positions.count, "aux positions", positions)

//: ## 2. Leur empreinte MD5 : identique
let md5A = Data(Insecure.MD5.hash(data: messageA))
let md5B = Data(Insecure.MD5.hash(data: messageB))
afficher("MD5(A)", md5A)
afficher("MD5(B)", md5B)
print("Même empreinte MD5 ?", md5A == md5B)

//: ## 3. Leur empreinte SHA-256 : différente
let sha256A = Data(SHA256.hash(data: messageA))
let sha256B = Data(SHA256.hash(data: messageB))
afficher("SHA-256(A)", sha256A)
afficher("SHA-256(B)", sha256B)
print("Même empreinte SHA-256 ?", sha256A == sha256B)

//: ## 4. On ajoute la même suite aux deux messages : la collision tient toujours
let suite = Data(" · document signé par l'autorité".utf8)
let md5ASuite = Data(Insecure.MD5.hash(data: messageA + suite))
let md5BSuite = Data(Insecure.MD5.hash(data: messageB + suite))
print("Toujours la même empreinte MD5 après ajout ?", md5ASuite == md5BSuite)

/*:
 - Experiment: Changez **un seul octet** de `messageB` (par exemple le premier, `d1` en `d0`). La collision disparaît : les deux empreintes MD5 n'ont plus rien à voir.

 ## ✅ Résultats attendus et explications
 - **Différents ?** → **true**, et **6 octets** diffèrent (positions 19, 45, 59, 83, 109 et 123). *Pourquoi :* les différences sont choisies avec une précision extrême : c'est tout le travail de l'attaque.
 - **Même empreinte MD5 ?** → **true** : `79054025255fb1a26e4bc422aef54eb4` pour les deux. *Pourquoi :* MD5 a perdu sa résistance aux collisions.
 - **Même empreinte SHA-256 ?** → **false**. *Pourquoi :* ces messages sont fabriqués pour MD5 seulement. Aucune collision SHA-256 n'est connue.
 - **Après l'ajout de la même suite ?** → **true**. *Pourquoi :* MD5 traite le message par blocs ; une fois les deux « états internes » identiques, tout ce qu'on ajoute derrière donne la même empreinte. C'est ce qui permet de construire de vrais documents qui collisionnent, comme les certificats de 2008.

 **À retenir**
 - Une collision n'est pas une curiosité : elle permet de **transférer une signature** d'un document à un autre.
 - `Insecure.MD5` : même CryptoKit range MD5 dans un espace de noms appelé **« Insecure »**. MD5 ne sert plus que pour la compatibilité, jamais pour la sécurité.

 ---
 ### Équivalent OpenSSL
 ```bash
 printf 'd131dd02…' | xxd -r -p | openssl dgst -md5      # même résultat pour A et B
 printf 'd131dd02…' | xxd -r -p | openssl dgst -sha256   # résultats différents
 ```
 ### Équivalent Java
 ```java
 byte[] a = HexFormat.of().parseHex("d131dd02…");
 MessageDigest.getInstance("MD5").digest(a);       // 79054025… pour A et pour B
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
