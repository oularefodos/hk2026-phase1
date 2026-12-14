-- HK 2026 : ajouts de l'équipe (le schéma 001 n'est pas modifié).

-- Pas d'index sur events.leaf_hash : à 15 000 événements/s, un index sur 64 caractères aléatoires
-- coûte plus cher que tout le reste de l'insertion. La recherche par hash de feuille parcourt donc
-- la base chaude (rare, et limitée à 30 recherches par minute et par dossier).

-- Preuve d'effacement consultable, sans donnée personnelle :
-- sujet pseudonymisé, date, référence publique de la clé détruite, ligne d'audit correspondante.
CREATE TABLE IF NOT EXISTS erasure_proofs (
    subject_pseudo text        PRIMARY KEY,
    destroyed_at   timestamptz NOT NULL,
    key_ref        text,                    -- SHA-256 tronqué de la clé chiffrée détruite (NULL si aucune clé)
    audit_seq      bigint      NOT NULL,
    audit_hash     text        NOT NULL
);

-- Deux index du socle que rien ne lit (ni l'API, ni les tableaux de bord) : chacun coûte environ
-- 2,5 ms par lot de 500 à l'écriture. La recherche forensique passe par log_id, batch_id, les
-- pseudonymes d'IP et le sujet, qui gardent leurs index.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
