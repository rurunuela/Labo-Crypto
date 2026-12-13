/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 5 · 3 — La chaîne de confiance, comme un client
 **La question :** que vérifie un Mac ou un iPhone avant d'accepter le certificat d'un serveur ?

 **Ce que montre cette page :** la PKI du kit du TP 5 (racine, intermédiaire, `localhost`) évaluée par `SecTrust`, avec la racine « Labo Racine » comme **seule ancre de confiance** :
 1. la chaîne complète, pour le nom `localhost` ;
 2. la même chaîne, sans l'intermédiaire ;
 3. la même chaîne, pour un autre nom (`exemple.fr`) ;
 4. le certificat d'`ancien.localhost`, avec la politique « X.509 de base » (qui ne regarde pas le nom), puis avec la politique SSL pour `localhost` ;
 5. la chaîne évaluée au 1er janvier 2028.

 - Note: Framework **Security**, Mac seulement. C'est l'équivalent de `openssl verify` (TP 5) et de `CertPathValidator` (atelier 5), avec en plus le contrôle du nom.
 */
import Foundation
import Security

let racine = SecCertificateCreateWithData(nil, derDepuisPEM(Kit5.racine) as CFData)!
let intermediaire = SecCertificateCreateWithData(nil, derDepuisPEM(Kit5.intermediaire) as CFData)!
let serveur = SecCertificateCreateWithData(nil, derDepuisPEM(Kit5.serveur) as CFData)!
let compromis = SecCertificateCreateWithData(nil, derDepuisPEM(Kit5.compromis) as CFData)!

/// Évalue une chaîne avec la racine du labo comme seule ancre, et affiche le verdict.
func evaluer(_ titre: String, _ chaine: [SecCertificate], _ politique: SecPolicy, date: Date? = nil) {
    var confiance: SecTrust?
    SecTrustCreateWithCertificates(chaine as CFArray, politique, &confiance)
    SecTrustSetAnchorCertificates(confiance!, [racine] as CFArray)
    SecTrustSetAnchorCertificatesOnly(confiance!, true)              // le magasin du système est ignoré
    SecTrustSetNetworkFetchAllowed(confiance!, false)                // pas de téléchargement d'intermédiaire
    if let date { SecTrustSetVerifyDate(confiance!, date as CFDate) }
    var erreur: CFError?
    let ok = SecTrustEvaluateWithError(confiance!, &erreur)
    let taille = SecTrustGetCertificateCount(confiance!)
    print(titre.padding(toLength: 46, withPad: " ", startingAt: 0), ok ? "ACCEPTÉ  (chaîne de \(taille))" : "REFUSÉ")
    if let erreur { print("    →", CFErrorCopyDescription(erreur)! as String) }
}

let sslLocalhost = SecPolicyCreateSSL(true, "localhost" as CFString)
evaluer("1. localhost, chaîne complète", [serveur, intermediaire], sslLocalhost)
evaluer("2. localhost, sans l'intermédiaire", [serveur], sslLocalhost)
evaluer("3. le même certificat pour exemple.fr", [serveur, intermediaire], SecPolicyCreateSSL(true, "exemple.fr" as CFString))
evaluer("4a. ancien.localhost, X.509 de base", [compromis, intermediaire], SecPolicyCreateBasicX509())
evaluer("4b. ancien.localhost, SSL pour localhost", [compromis, intermediaire], sslLocalhost)
evaluer("5. localhost, le 1er janvier 2028", [serveur, intermediaire], sslLocalhost,
        date: ISO8601DateFormatter().date(from: "2028-01-01T00:00:00Z"))

/*:
 ## ✅ Résultats attendus et explications
 - **1** → **ACCEPTÉ (chaîne de 3)** : serveur, intermédiaire, racine. Le serveur n'envoie pas la racine : `SecTrust` l'ajoute depuis les ancres.
 - **2** → **REFUSÉ** : il manque un maillon (l'erreur 20 d'`openssl verify`). `SecTrustSetNetworkFetchAllowed(false)` empêche le système d'aller chercher l'intermédiaire sur le réseau, ce qu'il fait parfois pour les vrais sites.
 - **3** → **REFUSÉ** : le nom ne correspond pas au SAN (l'erreur 62). La politique SSL vérifie le nom ; c'est ce que fait `URLSession` à chaque connexion.
 - **4a** → **ACCEPTÉ** : la politique « X.509 de base » vérifie la chaîne, les dates et les usages, **pas le nom**, exactement comme `CertPathValidator` à l'atelier. **4b** → **REFUSÉ** : avec la politique SSL, `ancien.localhost` n'est pas `localhost`.
 - **5** → **REFUSÉ** : le certificat a expiré le 1er juin 2027 (l'erreur 10).
 - La révocation n'est pas contrôlée ici : elle demande une politique à part (`SecPolicyCreateRevocation`) et l'accès aux CRL publiées par l'AC.

 **À retenir :** valider un certificat = la chaîne jusqu'à une ancre + les dates + les usages + **le nom**. Les quatre, sinon l'homme du milieu passe.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
