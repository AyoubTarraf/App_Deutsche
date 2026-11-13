const fs = require('fs');
const path = require('path');

function findLocalFile(filename) {
    const candidates = [
        path.resolve(__dirname, filename),
        path.resolve(__dirname, '..', filename),
        path.resolve(__dirname, '../..', filename),
        path.resolve(process.cwd(), filename)
    ];
    for (const p of candidates) {
        if (fs.existsSync(p)) return p;
    }
    return candidates[0];
}

async function readGithubJson(owner, repo, branch, token, filePath, fallbackLocalPath) {
    if (owner && repo && token) {
        const branchesToTry = branch ? [branch, 'main', 'master'] : ['main', 'master'];
        const uniqueBranches = [...new Set(branchesToTry)];

        for (const br of uniqueBranches) {
            try {
                const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${filePath}?ref=${encodeURIComponent(br)}`;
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
                    return { data: JSON.parse(content), sha: meta.sha, branchUsed: br, fromGithub: true };
                }
            } catch (err) {
                // Continue vers la branche suivante ou le fichier local
            }
        }
    }

    if (fs.existsSync(fallbackLocalPath)) {
        const raw = fs.readFileSync(fallbackLocalPath, 'utf8');
        return { data: JSON.parse(raw), sha: null, branchUsed: branch || 'main', fromGithub: false };
    }
    throw new Error(`Fichier ${filePath} introuvable.`);
}

async function writeGithubJson(owner, repo, branch, token, filePath, dataObj, commitMessage, existingSha = null) {
    if (!owner || !repo || !token) {
        throw new Error("Token GitHub (GH_TOKEN) manquant. Ajoute-le dans Netlify ou dans le panneau Admin.");
    }
    const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${filePath}`;
    const ghHeaders = {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'Netlify-Vocab-Security-Server'
    };

    let sha = existingSha;
    let targetBranch = branch || 'main';

    if (!sha) {
        for (const br of [...new Set([targetBranch, 'main', 'master'])]) {
            const getRes = await fetch(`${apiUrl}?ref=${encodeURIComponent(br)}`, { headers: ghHeaders });
            if (getRes.ok) {
                const meta = await getRes.json();
                sha = meta.sha;
                targetBranch = br;
                break;
            }
        }
    }

    const jsonString = JSON.stringify(dataObj, null, 2);
    // [skip ci] empêche Netlify de lancer un Build à chaque modification quotidienne
    const finalMsg = commitMessage.includes('[skip ci]') ? commitMessage : `${commitMessage} [skip ci]`;

    const putBody = {
        message: finalMsg,
        content: Buffer.from(jsonString, 'utf8').toString('base64'),
        branch: targetBranch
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

    // Mot de passe Admin configuré sur "T@rr@f" (+ variable d'environnement ADMIN_CODE si définie)
    const envAdmin = (process.env.ADMIN_CODE || '').trim();
    const validAdminCodes = new Set(['T@rr@f']);
    if (envAdmin) validAdminCodes.add(envAdmin);

    const GH_OWNER = (process.env.GH_OWNER || 'AyoubTarraf').trim();
    const GH_REPO = (process.env.GH_REPO || 'App_Deutsche').trim();
    const GH_BRANCH = (process.env.GH_BRANCH || 'main').trim();
    const headerToken = (event.headers['x-gh-token'] || '').trim();
    const GH_TOKEN = (process.env.GH_TOKEN || headerToken || '').trim();

    const clientCode = (event.headers['x-access-code'] || '').trim();
    const clientDeviceId = (event.headers['x-device-id'] || '').trim();
    const clientDeviceInfo = (event.headers['x-device-info'] || 'Appareil inconnu').trim().slice(0, 80);

    if (!clientCode) {
        return { statusCode: 401, headers, body: JSON.stringify({ error: "Veuillez saisir votre mot de passe." }) };
    }

    const isAdmin = validAdminCodes.has(clientCode);

    const localDataPath = findLocalFile('Data.json');
    const localUsersPath = findLocalFile('Users.json');

    try {
        let usersState = {
            users: [
                { code: "USER1-2026", label: "Utilisateur Autorisé 1", deviceId: null, deviceInfo: null, lockedAt: null, active: true }
            ]
        };
        let usersSha = null;
        let activeBranch = GH_BRANCH;

        try {
            const uRes = await readGithubJson(GH_OWNER, GH_REPO, GH_BRANCH, GH_TOKEN, 'Users.json', localUsersPath);
            if (uRes.data && Array.isArray(uRes.data.users)) {
                usersState = uRes.data;
            }
            usersSha = uRes.sha;
            activeBranch = uRes.branchUsed || GH_BRANCH;
        } catch (e) {
            // Garde la liste par défaut si Users.json n'est pas encore sur GitHub
        }

        // VÉRIFICATION D'ACCÈS POUR UN UTILISATEUR INVITÉ (1 MOT DE PASSE = 1 SEUL APPAREIL)
        if (!isAdmin) {
            const matchedUser = usersState.users.find(
                u => String(u.code || '').trim() === clientCode && u.active !== false
            );

            if (!matchedUser) {
                return {
                    statusCode: 401,
                    headers,
                    body: JSON.stringify({ error: "❌ Mot de passe incorrect ou révoqué par l'administrateur." })
                };
            }

            if (!clientDeviceId || clientDeviceId.length < 8) {
                return {
                    statusCode: 400,
                    headers,
                    body: JSON.stringify({ error: "Identifiant d'appareil manquant." })
                };
            }

            // Cas 1 : 1re connexion -> Verrouillage automatique sur cet appareil
            if (!matchedUser.deviceId) {
                matchedUser.deviceId = clientDeviceId;
                matchedUser.deviceInfo = clientDeviceInfo;
                matchedUser.lockedAt = new Date().toISOString().slice(0, 16).replace('T', ' ');

                if (GH_OWNER && GH_REPO && GH_TOKEN) {
                    try {
                        await writeGithubJson(
                            GH_OWNER, GH_REPO, activeBranch, GH_TOKEN,
                            'Users.json', usersState,
                            `Verrouillage appareil pour ${matchedUser.label || matchedUser.code} [skip ci]`,
                            usersSha
                        );
                    } catch (errLock) {
                        console.warn("Lock local uniquement (GH_TOKEN non configuré) :", errLock.message);
                    }
                }
            }
            // Cas 2 : Mot de passe déjà lié à un autre appareil -> Blocage immédiat
            else if (matchedUser.deviceId !== clientDeviceId) {
                return {
                    statusCode: 403,
                    headers,
                    body: JSON.stringify({
                        error: "⛔ Ce mot de passe est personnel et déjà verrouillé sur un autre appareil. Le partage est bloqué."
                    })
                };
            }
        }

        // ==================== REQUÊTE GET : LECTURE DE DATA.JSON ====================
        if (event.httpMethod === 'GET') {
            const vocabRes = await readGithubJson(GH_OWNER, GH_REPO, activeBranch, GH_TOKEN, 'Data.json', localDataPath);
            const responsePayload = {
                role: isAdmin ? 'admin' : 'user',
                vocabulary: vocabRes.data,
                ghConfigured: Boolean(GH_OWNER && GH_REPO && GH_TOKEN)
            };
            if (isAdmin) {
                responsePayload.users = usersState.users;
            }
            return {
                statusCode: 200,
                headers,
                body: JSON.stringify(responsePayload)
            };
        }

        // ==================== REQUÊTE PUT : SAUVEGARDE ADMIN ====================
        if (event.httpMethod === 'PUT') {
            if (!isAdmin) {
                return {
                    statusCode: 403,
                    headers,
                    body: JSON.stringify({ error: "Action strictement réservée à l'administrateur." })
                };
            }

            const payload = JSON.parse(event.body || '{}');

            if (payload.action === 'update_users' && Array.isArray(payload.users)) {
                usersState.users = payload.users;
                await writeGithubJson(
                    GH_OWNER, GH_REPO, activeBranch, GH_TOKEN,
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

            if (Array.isArray(payload.vocabulary)) {
                await writeGithubJson(
                    GH_OWNER, GH_REPO, activeBranch, GH_TOKEN,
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
