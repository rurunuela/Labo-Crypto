#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M1-1 Hasard   (version script, pour le Terminal)
//  Lancer :   xcrun swift M1-1-hasard.swift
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
 [◀︎ Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # 1 · Bon et mauvais hasard
 **Question :** AES accepte n'importe quels 32 octets comme clé. Qu'est-ce qui fait une **bonne** clé ?

 **À retenir :** une clé n'est sûre que si personne ne peut la **deviner**. Elle doit venir d'un **générateur d'aléa cryptographique** (CSPRNG), jamais d'un texte ni d'un générateur à graine fixe.

 ## Ce qu'on utilise sur cette page
 - `SymmetricKey` (CryptoKit) : une clé secrète. `SymmetricKey(size: .bits256)` tire 256 bits dans le générateur sûr du système.
 - `withUnsafeBytes { Data($0) }` : CryptoKit ne laisse pas lire une clé directement (par prudence). Cette formule copie ses octets dans un `Data`, **uniquement pour les afficher** dans un cadre pédagogique.
 - `GenerateurPrevisible` (dans `Sources/Outils.swift`) : un générateur à graine fixe, qui sert de **contre-exemple**.
 */
import CryptoKit
import Foundation

//: ## Une bonne clé : l'aléa du système
// Le système puise dans des sources d'entropie matérielles : le résultat est imprévisible.
let cle = SymmetricKey(size: .bits256)
// Copie des octets de la clé, pour les afficher (à ne jamais faire en production).
let octetsCle = cle.withUnsafeBytes { Data($0) }
afficher("Clé aléatoire", octetsCle)

//: ## Un mauvais hasard : une graine fixe
//: Le générateur prévisible redonne **toujours la même suite** à partir de la même graine.
var generateurPrevisible = GenerateurPrevisible(graine: 2026)
// 32 tirages d'un octet (0 à 255) avec ce générateur.
let cleFaible = Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generateurPrevisible) })
afficher("Clé prévisible", cleFaible)

//: ## Une clé-phrase : du texte
//: 32 caractères font 32 octets, et AES les accepterait. Mais ce sont des lettres.
let clePhrase = Data("Equipe chiffre : voici ma cle !!".utf8)
afficher("Clé-phrase", clePhrase)

// Un octet dont le premier bit vaut 0 a une valeur inférieure à 128 (0x80).
let premierBitAZeroPhrase = clePhrase.filter { $0 & 0x80 == 0 }.count
let premierBitAZeroAlea = octetsCle.filter { $0 & 0x80 == 0 }.count
print("Octets dont le premier bit vaut 0 : phrase \(premierBitAZeroPhrase)/32, aléatoire \(premierBitAZeroAlea)/32")

/*:
 - Experiment: Relancez la page plusieurs fois. Quelle clé change, laquelle reste identique ? Changez ensuite la graine (`2026`) : la clé prévisible change… mais redevient fixe.

 ## ✅ Résultats attendus et explications
 - **Clé aléatoire** → 32 octets, **différents à chaque exécution**. *Pourquoi :* `SymmetricKey` puise dans le générateur d'aléa sûr du système : impossible à prévoir.
 - **Clé prévisible** → 32 octets, **identiques à chaque exécution**. *Pourquoi :* une graine fixe donne toujours la même suite. Qui connaît l'algorithme et la graine reproduit la clé.
 - **Premiers bits à 0 (phrase)** → **32/32**. *Pourquoi :* les caractères du texte (ASCII) ont tous une valeur inférieure à 128 : leur premier bit vaut toujours 0.
 - **Premiers bits à 0 (aléatoire)** → **environ 16/32**, variable (souvent entre 10 et 22). *Pourquoi :* chaque bit vaut 0 ou 1 avec une chance sur deux.

 **Remarques**
 - Les valeurs de la clé prévisible **ne sont pas les mêmes** qu'avec `new Random(2026)` en Java : ce sont deux algorithmes différents. Ce qui compte, c'est qu'elles **ne changent pas** d'une exécution à l'autre.
 - On ne « voit » pas l'aléa sur 32 octets : on constate **l'absence de structure par contraste** avec la clé-phrase. C'est le principe de la démo « Bon et mauvais hasard ».
 - Important: Si l'on doit partir d'un mot de passe, on ne prend jamais ses octets tels quels : on **dérive** une clé avec un sel (PBKDF2, Argon2). Ce sera vu au module 3.

 ---
 ### Équivalent Java (atelier 1, bonus)
 ```java
 byte[] cleSecureRandom = new byte[32];
 new SecureRandom().nextBytes(cleSecureRandom);   // bon hasard
 byte[] cleRandom = new byte[32];
 new Random(2026).nextBytes(cleRandom);           // graine fixe : toujours la même suite
 ```
 ### Équivalent OpenSSL (TP 1, étape 2)
 ```bash
 openssl rand -hex 32
 ```

 [◀︎ Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
