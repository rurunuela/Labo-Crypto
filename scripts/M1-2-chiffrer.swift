#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M1-2 Chiffrer   (version script, pour le Terminal)
//  Lancer :   xcrun swift M1-2-chiffrer.swift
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

 # 2 · Chiffrer et déchiffrer — la confidentialité
 **Question :** comment rendre un message illisible pour qui n'a pas la clé ?

 **À retenir :** la **même clé** sert à chiffrer et à déchiffrer : c'est le chiffrement **symétrique**. Sans la clé, le chiffré est illisible.

 ## Ce qu'on utilise sur cette page
 - `AES.GCM.seal(message, using: cle)` : chiffre le message avec AES en mode GCM, le mode recommandé par défaut aujourd'hui.
 - `AES.GCM.SealedBox` : la « boîte scellée » renvoyée par `seal`. Elle contient trois éléments :
   - `nonce` : un nombre aléatoire à usage unique (12 octets), tiré automatiquement ;
   - `ciphertext` : le message chiffré ;
   - `tag` : un sceau de 16 octets qui détecte toute modification.
 - `combined` : les trois éléments mis bout à bout. C'est ce qu'on stocke ou qu'on transmet.
 - `AES.GCM.open(boite, using: cle)` : vérifie le tag, puis déchiffre.
 - Note: Le nonce, le tag et le choix du mode GCM sont détaillés au **module 3**. Ici, on se contente de constater que ça fonctionne.
 */
import CryptoKit
import Foundation

// Une clé secrète de 256 bits, partagée par l'expéditeur et le destinataire.
let cle = SymmetricKey(size: .bits256)
let message = Data("Bonjour labo".utf8)

//: ## Chiffrer
// try! : on sait que cette opération ne peut pas échouer ici.
let boite = try! AES.GCM.seal(message, using: cle)

afficher("Nonce  ", boite.nonce.withUnsafeBytes { Data($0) })
afficher("Chiffré", boite.ciphertext)
afficher("Tag    ", boite.tag)

//: La forme « tout-en-un » à transmettre : nonce + chiffré + tag.
if let toutEnUn = boite.combined {
    afficher("Tout-en-un", toutEnUn)
}

//: ## Déchiffrer avec la bonne clé
let clair = try! AES.GCM.open(boite, using: cle)
print("Déchiffré :", String(decoding: clair, as: UTF8.self))

//: ## Et avec une autre clé ?
//: Le déchiffrement **échoue** : on l'attrape avec `do / catch` pour afficher l'erreur.
let autreCle = SymmetricKey(size: .bits256)
do {
    _ = try AES.GCM.open(boite, using: autreCle)
} catch {
    print("Avec une autre clé : échec du déchiffrement (\(error))")
}

/*:
 - Experiment: Relancez la page : le nonce, le chiffré et le tag changent à chaque fois, alors que le message est le même. Remplacez ensuite « Bonjour labo » par un texte plus long : la taille du chiffré suit celle du message.

 ## ✅ Résultats attendus et explications
 - **Nonce** → **12 octets**, différents à chaque exécution. *Pourquoi :* `seal` tire un nonce aléatoire ; 12 octets est la taille standard en GCM.
 - **Chiffré** → **12 octets**, comme le message. *Pourquoi :* GCM chiffre « en flot » : pas de remplissage, la taille ne change pas.
 - **Tag** → **16 octets**. *Pourquoi :* c'est le sceau d'intégrité ; toute modification du chiffré sera détectée (module 3).
 - **Tout-en-un** → **40 octets** = 12 + 12 + 16. *Pourquoi :* c'est ce qu'on transmet réellement au destinataire.
 - **Déchiffré** → « Bonjour labo ». *Pourquoi :* même clé, même nonce : on retrouve le message.
 - **Avec une autre clé** → **erreur** (`authenticationFailure`). *Pourquoi :* le tag ne correspond pas. GCM **refuse** de rendre un résultat plutôt que de rendre du charabia.

 **Remarques**
 - Le chiffré change à **chaque exécution**, même pour un message identique, puisque la clé et le nonce changent.
 - **Différence avec Java :** Java renvoie un seul tableau de **28 octets** (le chiffré suivi du tag), et le nonce est géré à part. Swift range les trois éléments dans la boîte scellée. Les deux suivent la même norme.
 - Important: Avec une même clé, **on ne réutilise jamais un nonce**. CryptoKit en tire un nouveau à chaque `seal`, ce qui évite l'erreur.

 ---
 ### Équivalent Java (atelier 1, exercice 1)
 ```java
 KeyGenerator generateurAES = KeyGenerator.getInstance("AES");
 generateurAES.init(256);
 SecretKey cle = generateurAES.generateKey();
 byte[] nonce = new byte[12];
 new SecureRandom().nextBytes(nonce);

 Cipher chiffreur = Cipher.getInstance("AES/GCM/NoPadding");
 chiffreur.init(Cipher.ENCRYPT_MODE, cle, new GCMParameterSpec(128, nonce));
 byte[] chiffre = chiffreur.doFinal(message);          // chiffré + tag

 Cipher dechiffreur = Cipher.getInstance("AES/GCM/NoPadding");
 dechiffreur.init(Cipher.DECRYPT_MODE, cle, new GCMParameterSpec(128, nonce));
 byte[] dechiffre = dechiffreur.doFinal(chiffre);
 ```
 ### Équivalent OpenSSL (TP 1, étape 3)
 ```bash
 openssl enc -aes-256-cbc -pbkdf2 -in message.txt -out message.enc
 openssl enc -d -aes-256-cbc -pbkdf2 -in message.enc
 ```
 OpenSSL utilise ici le mode CBC, car `openssl enc` ne gère pas GCM (module 3).

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
