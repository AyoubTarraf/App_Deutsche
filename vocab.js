const fs = require('fs');
const path = require('path');

// Fonctions utilitaires pour lire et écrire sur GitHub avec [skip ci] (0 crédit Netlify consommé)
async function readGithubJson(owner, repo, branch, token, filePath, fallbackLocalPath) {
    if (owner && repo && token) {
        const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${filePath}?ref=${encodeURIComponent(branch)}`;
        const res = await fetch(apiUrl, {
            headers: {
                'Authorization': `Bearer ${token}`,
                'Accept': 'application/vnd.github+json',
                'User-Agent': 'Netlify-Vocab-Security-Server'
            }
        });
        if (res.ok) {
            const meta = await res.json();
            const content = Buffer.from(meta.content, 'base64').toString('utf8');
            return { data: JSON.parse(content), sha: meta.sha, fromGithub: true };
        }
    }
    const raw = fs.readFileSync(fallbackLocalPath, 'utf8');
    return { data: JSON.parse(raw), sha: null, fromGithub: false };
}

async function writeGithubJson(owner, repo, branch, token, filePath, dataObj, commitMessage, existingSha = null) {
    if (!owner || !repo || !token) {
        throw new Error("Variables GH_OWNER, GH_REPO ou GH_TOKEN manquantes dans Netlify.");
    }
    const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${filePath}`;
    const ghHeaders = {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'Netlify-Vocab-Security-Server'
    };

    let sha = existingSha;
    if (!sha) {
        const getRes = await fetch(`${apiUrl}?ref=${encodeURIComponent(branch)}`, { headers: ghHeaders });
        if (getRes.ok) {
            const meta = await getRes.json();
            sha = meta.sha;
        }
    }

    const jsonString = JSON.stringify(dataObj, null, 2);
    // [skip ci] garantit que Netlify NE LANCE AUCUN BUILD lors des ajouts quotidiens
    const finalMsg = commitMessage.includes('[skip ci]') ? commitMessage : `${commitMessage} [skip ci]`;

    const putBody = {
        message: finalMsg,
        content: Buffer.from(jsonString, 'utf8').toString('base64'),
        branch: branch
    };
    if (sha) putBody.sha = sha;

    const putRes = await fetch(apiUrl, {
        method: 'PUT',
        headers: { ...ghHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify(putBody)
    });

    if (!putRes.ok) {
        const errData = await putRes.json().catch(() => ({}));
        throw new Error(errData.message || `Erreur GitHub HTTP ${putRes.status}`);
    }
    return true;
}

exports.handler = async (event) => {
    const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate'
    };

    const ADMIN_CODE = (process.env.ADMIN_CODE || "AYOUB-ADMIN-2026").trim();
    const GH_OWNER = process.env.GH_OWNER;
    const GH_REPO = process.env.GH_REPO;
    const GH_BRANCH = process.env.GH_BRANCH || 'main';
    const GH_TOKEN = process.env.GH_TOKEN;

    const clientCode = (event.headers['x-access-code'] || '').trim();
    const clientDeviceId = (event.headers['x-device-id'] || '').trim();
    const clientDeviceInfo = (event.headers['x-device-info'] || 'Appareil inconnu').trim().slice(0, 80);

    if (!clientCode) {
        return { statusCode: 401, headers, body: JSON.stringify({ error: "Veuillez saisir votre mot de passe." }) };
    }

    const isAdmin = (clientCode === ADMIN_CODE);

    const findLocalFile = (filename) => {
        for (const rel of [filename, `../${filename}`, `../../${filename}`]) {
            const p = path.resolve(__dirname, rel);
            if (fs.existsSync(p)) return p;
        }
        return path.resolve(__dirname, `../${filename}`);
    };
    const localDataPath = findLocalFile('Data.json');
    const localUsersPath = findLocalFile('Users.json');

    try {
        // Chargement de la liste des utilisateurs et de leurs appareils liés (Users.json)
        let usersState = { users: [] };
        let usersSha = null;
        try {
            const uRes = await readGithubJson(GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN, 'Users.json', localUsersPath);
            usersState = uRes.data && Array.isArray(uRes.data.users) ? uRes.data : { users: [] };
            usersSha = uRes.sha;
        } catch (e) {
            usersState = { users: [{ code: "USER1-2026", label: "Utilisateur 1", deviceId: null, deviceInfo: null, lockedAt: null, active: true }] };
        }

        // VÉRIFICATION D'ACCÈS POUR UN UTILISATEUR NON-ADMIN (VERROUILLAGE SUR 1 SEUL APPAREIL)
        if (!isAdmin) {
            const matchedUser = usersState.users.find(u => u.code === clientCode && u.active !== false);

            if (!matchedUser) {
                return {
                    statusCode: 401,
                    headers,
                    body: JSON.stringify({ error: "❌ Mot de passe invalide ou révoqué par l'administrateur." })
                };
            }

            if (!clientDeviceId || clientDeviceId.length < 10) {
                return {
                    statusCode: 400,
                    headers,
                    body: JSON.stringify({ error: "Identifiant d'appareil manquant." })
                };
            }

            // Cas 1 : Première connexion de cet utilisateur -> on verrouille automatiquement le mot de passe sur SON appareil
            if (!matchedUser.deviceId) {
                matchedUser.deviceId = clientDeviceId;
                matchedUser.deviceInfo = clientDeviceInfo;
                matchedUser.lockedAt = new Date().toISOString().slice(0, 16).replace('T', ' ');

                if (GH_OWNER && GH_REPO && GH_TOKEN) {
                    try {
                        await writeGithubJson(
                            GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN,
                            'Users.json', usersState,
                            `Verrouillage appareil pour ${matchedUser.label || matchedUser.code} [skip ci]`,
                            usersSha
                        );
                    } catch (errLock) {
                        console.warn("Impossible d'enregistrer le lock sur GitHub:", errLock.message);
                    }
                }
            }
            // Cas 2 : Le mot de passe est déjà verrouillé sur un appareil, et quelqu'un essaie de l'utiliser sur un AUTRE appareil !
            else if (matchedUser.deviceId !== clientDeviceId) {
                return {
                    statusCode: 403,
                    headers,
                    body: JSON.stringify({
                        error: "⛔ Ce mot de passe est personnel et déjà verrouillé sur un autre appareil. Le partage de mot de passe est bloqué."
                    })
                };
            }
        }

        // ==================== REQUÊTE GET : CHARGEMENT DE DATA.JSON ====================
        if (event.httpMethod === 'GET') {
            const vocabRes = await readGithubJson(GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN, 'Data.json', localDataPath);
            const responsePayload = {
                role: isAdmin ? 'admin' : 'user',
                vocabulary: vocabRes.data
            };
            // Si c'est Ayoub (Admin), on lui renvoie aussi la liste des utilisateurs et de leurs appareils
            if (isAdmin) {
                responsePayload.users = usersState.users;
            }
            return {
                statusCode: 200,
                headers,
                body: JSON.stringify(responsePayload)
            };
        }

        // ==================== REQUÊTE PUT : ACTIONS ADMIN (MOTS QUOTIDIENS OU GESTION UTILISATEURS) ====================
        if (event.httpMethod === 'PUT') {
            if (!isAdmin) {
                return {
                    statusCode: 403,
                    headers,
                    body: JSON.stringify({ error: "Action strictement réservée à l'administrateur." })
                };
            }

            const payload = JSON.parse(event.body || '{}');

            // Action A : Mise à jour de la liste des utilisateurs / mots de passe / réinitialisation d'appareil
            if (payload.action === 'update_users' && Array.isArray(payload.users)) {
                usersState.users = payload.users;
                await writeGithubJson(
                    GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN,
                    'Users.json', usersState,
                    `${payload.commitMsg || 'Mise à jour des accès utilisateurs'} [skip ci]`,
                    usersSha
                );
                return {
                    statusCode: 200,
                    headers,
                    body: JSON.stringify({ status: "ok", users: usersState.users })
                };
            }

            // Action B : Mise à jour quotidienne de Data.json (Ajout / Modification / Nettoyage de mots)
            if (Array.isArray(payload.vocabulary)) {
                await writeGithubJson(
                    GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN,
                    'Data.json', payload.vocabulary,
                    `${payload.commitMsg || 'Mise à jour quotidienne Data.json'} [skip ci]`
                );
                return {
                    statusCode: 200,
                    headers,
                    body: JSON.stringify({ status: "ok", count: payload.vocabulary.length })
                };
            }

            return { statusCode: 400, headers, body: JSON.stringify({ error: "Requête PUT invalide." }) };
        }

        return { statusCode: 405, headers, body: JSON.stringify({ error: "Méthode HTTP non supportée." }) };
    } catch (err) {
        return {
            statusCode: 500,
            headers,
            body: JSON.stringify({ error: "Erreur serveur : " + err.message })
        };
    }
};
