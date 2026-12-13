#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M1-5 Echanger   (version script, pour le Terminal)
//  Lancer :   xcrun swift M1-5-echanger.swift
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

 # 5 · Échanger une clé — le secret partagé
 **Question :** comment deux personnes peuvent-elles se mettre d'accord sur un secret sans jamais le faire circuler ?

 **À retenir :** chacun combine **sa clé privée** avec **la clé publique de l'autre**. Les deux obtiennent le **même secret**, alors que seules les clés publiques ont circulé. C'est le principe de **Diffie-Hellman**.

 ## Ce qu'on utilise sur cette page
 - `Curve25519.KeyAgreement.PrivateKey()` : génère une paire de clés **X25519**, faite pour l'échange de clés.
 - `publicKey.rawRepresentation` : les 32 octets de la clé publique, ceux qu'on envoie à l'autre.
 - `sharedSecretFromKeyAgreement(with:)` : combine sa clé privée avec la clé publique de l'autre, et renvoie un `SharedSecret`.
 - Note: X25519 et Ed25519 (page précédente) utilisent la même famille de courbe, mais ce sont deux outils distincts : X25519 pour **échanger**, Ed25519 pour **signer**.
 */
import CryptoKit
import Foundation

// Alice et Bob génèrent chacun leur paire de clés, chacun de leur côté.
let alice = Curve25519.KeyAgreement.PrivateKey()
let bob = Curve25519.KeyAgreement.PrivateKey()

//: Seules les clés publiques circulent :
afficher("Clé publique d'Alice", alice.publicKey.rawRepresentation)
afficher("Clé publique de Bob  ", bob.publicKey.rawRepresentation)

//: ## Chacun calcule le secret de son côté
// Alice : sa clé privée + la clé publique de Bob.
let secretAlice = try! alice.sharedSecretFromKeyAgreement(with: bob.publicKey)
// Bob : sa clé privée + la clé publique d'Alice.
let secretBob = try! bob.sharedSecretFromKeyAgreement(with: alice.publicKey)

// Copie des octets du secret, uniquement pour les afficher.
let octetsAlice = secretAlice.withUnsafeBytes { Data($0) }
let octetsBob = secretBob.withUnsafeBytes { Data($0) }
afficher("Secret d'Alice", octetsAlice)
afficher("Secret de Bob ", octetsBob)
print("Identiques ?", octetsAlice == octetsBob)

/*:
 - Experiment: Ajoutez une troisième personne, Ève, qui ne connaît que les deux clés **publiques**. Peut-elle calculer le même secret ? Essayez `eve.sharedSecretFromKeyAgreement(with: alice.publicKey)` : elle obtient un autre secret, car il lui manque une clé privée.

 ## ✅ Résultats attendus et explications
 - **Clés publiques** → **32 octets** chacune, différentes à chaque exécution. *Pourquoi :* une clé publique X25519 est une seule coordonnée de 32 octets.
 - **Secrets d'Alice et de Bob** → **32 octets, identiques**. *Pourquoi :* chacun applique **son** secret à la clé publique de **l'autre** ; l'ordre des opérations ne change pas le résultat.
 - **Identiques ?** → **true**.

 **Remarques**
 - Note: **Pour aller plus loin (module 4) :** le secret ne sert pas tel quel. On en **dérive** une clé AES avec `hkdfDerivedSymmetricKey(...)`, puis on chiffre avec `AES.GCM`. C'est le chiffrement hybride.
 - CryptoKit renvoie un `SharedSecret`, **pas** une `SymmetricKey` : on ne peut pas chiffrer directement avec. Il **oblige** à dériver une clé, ce qui est la bonne pratique, car le secret brut n'est pas assez uniforme pour servir de clé tel quel.
 - Java, lui, renvoie le secret brut (`generateSecret()`) : la dérivation est à faire soi-même. C'est un bon point de comparaison au module 4.

 ---
 ### Équivalent Java (atelier 1, exercice 4)
 ```java
 KeyAgreement accordAlice = KeyAgreement.getInstance("X25519");
 accordAlice.init(alice.getPrivate());
 accordAlice.doPhase(bob.getPublic(), true);
 byte[] secretAlice = accordAlice.generateSecret();
 ```
 ### Équivalent OpenSSL (TP 1, étape 6)
 ```bash
 openssl pkeyutl -derive -inkey moi.pem -peerkey voisin_pub.pem | xxd -p -c 64
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
