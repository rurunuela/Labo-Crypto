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
