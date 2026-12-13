#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M1-3 Hacher   (version script, pour le Terminal)
//  Lancer :   xcrun swift M1-3-hacher.swift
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

// ===================== PAGE =====================

/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # 3 · Hacher — l'intégrité
 **Question :** comment savoir si un message a été modifié, même d'un seul caractère ?

 **À retenir :** une fonction de hachage produit une **empreinte** de taille fixe (32 octets pour SHA-256). La moindre modification la change entièrement. Le hachage **n'a pas de clé**.

 ## Ce qu'on utilise sur cette page
 - `SHA256.hash(data:)` : calcule l'empreinte SHA-256 et renvoie un `SHA256Digest`.
 - `Data(empreinte)` : convertit l'empreinte en octets pour l'afficher ou la comparer.
 - CryptoKit propose aussi `SHA384` et `SHA512` (et SHA-3 dans les versions récentes). On les verra au module 2.
 */
import CryptoKit
import Foundation

// Deux textes qui ne diffèrent que par une majuscule.
let empreinte1 = Data(SHA256.hash(data: Data("Bonjour labo".utf8)))
let empreinte2 = Data(SHA256.hash(data: Data("Bonjour Labo".utf8)))

afficher("« Bonjour labo »", empreinte1)
afficher("« Bonjour Labo »", empreinte2)

//: ## Le même résultat partout
//: Cette valeur est identique avec Java et avec OpenSSL : c'est la démo « Trois outils, un même résultat ».
let attendue = "b14c0fb5a883d440332486c405582c7e9f08fbd2e3ea5a05c4167154f1836ea4"
print("Identique à Java et OpenSSL ?", empreinte1.hex == attendue)

//: ## Le piège du retour à la ligne
//: `echo` ajoute un « \n » invisible à la fin du texte : un seul octet de plus, et l'empreinte change.
let avecRetourLigne = Data(SHA256.hash(data: Data("Bonjour labo\n".utf8)))
afficher("« Bonjour labo\\n »", avecRetourLigne)

/*:
 - Experiment: Hachez un texte très long (copiez un paragraphe entier) : l'empreinte fait toujours 32 octets. Puis hachez une chaîne vide `""` : elle a, elle aussi, une empreinte bien définie.

 ## ✅ Résultats attendus et explications
 - **« Bonjour labo »** → `b14c0fb5a883d440…1836ea4` (32 octets). *Pourquoi :* SHA-256 est une norme (FIPS 180-4) entièrement déterministe.
 - **Identique à Java et OpenSSL ?** → **true**. *Pourquoi :* même norme, même entrée, même résultat, quel que soit l'outil. Vérifié avec OpenSSL et Java 25.
 - **« Bonjour Labo »** → une empreinte **entièrement différente**. *Pourquoi :* c'est l'effet avalanche ; changer un seul caractère modifie environ la moitié des bits.
 - **« Bonjour labo\n »** → `e2dc1a4f1980ad6a…8281275c7`. *Pourquoi :* un seul octet de plus (le retour à la ligne) change tout. C'est ce que produit `echo`.

 **Remarques**
 - Important: Le hachage **n'a pas de clé** : n'importe qui peut recalculer une empreinte. Il protège contre les erreurs et les altérations **si l'empreinte arrive par un canal sûr**. Face à un attaquant qui peut tout modifier, il faut une clé : HMAC ou une signature (module 2).
 - C'est la page de référence pour la démo « Trois outils, un même résultat ».

 ---
 ### Équivalent Java (atelier 1, exercice 2)
 ```java
 MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
 byte[] empreinte = sha256.digest("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 ```
 ### Équivalent OpenSSL (TP 1, étape 4)
 ```bash
 printf "Bonjour labo" | openssl dgst -sha256
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
