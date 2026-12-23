require('dotenv').config();
const crypto = require('crypto');
const { Readable } = require('stream');
const audio = require('./audio');
const { joinVoiceChannel, entersState, VoiceConnectionStatus } = require('@discordjs/voice');
const fs = require('fs');
const path = require('path');
const express = require('express');
const { Client, GatewayIntentBits, SlashCommandBuilder, MessageFlags, ActionRowBuilder, ButtonBuilder, ButtonStyle, ChannelType, ContainerBuilder, TextDisplayBuilder, SeparatorBuilder, SeparatorSpacingSize, AttachmentBuilder } = require('discord.js');
const { parseMatchText, extractTimes } = require('./matchParser');

const { DISCORD_TOKEN, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, GUILD_ID, BOT_API_KEY, PORT = 3000 } = process.env;
// ROLES = "Head Caster:123,Caster:456" (highest first). Anyone with none of them is a "Member".
const ROLES = (process.env.ROLES || '').split(',').filter(Boolean).map(r => r.split(':').map(x => x.trim()));
const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers, GatewayIntentBits.GuildVoiceStates, GatewayIntentBits.MessageContent] });

const codes = new Map(); // userId -> { code, expires, user }
const tries = new Map(); // userId -> failed attempts
const newCode = () => crypto.randomBytes(5).toString('hex').toUpperCase(); // 10 characters
const rolesOf = (member) => ROLES.filter(([name, id]) =>
  member.roles.cache.has(id) || member.roles.cache.some(r => r.name.trim().toLowerCase() === name.toLowerCase())).map(([name]) => name); // every role they hold, in ROLES order
const roleOf = (member) => rolesOf(member)[0] || 'Member';
const hasRole = (member, names) => rolesOf(member).some(r => names.includes(r.toLowerCase()));
const CHECKER = ['checker', 'head checker'];
const CASTER = ['caster', 'head caster'], COMMENTATOR = ['commentator', 'head commentator'];

const needKey = (req, res, next) => {
  const a = Buffer.from(String(req.headers['x-api-key'] || '')), b = Buffer.from(String(BOT_API_KEY || ''));
  if (b.length && a.length === b.length && crypto.timingSafeEqual(a, b)) return next();
  res.status(401).json({ error: 'Bad bot API key.' });
};

const app = express();
app.use(express.json());
app.get('/health', (req, res) => res.json({ ok: true }));

// ---------- sign-in: the app sends the Discord OAuth code, the bot DMs a sign-in code ----------
app.post('/auth/discord', async (req, res) => {
  try {
    const { code, redirectUri } = req.body;
    const t = await fetch('https://discord.com/api/oauth2/token', { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code', code, redirect_uri: redirectUri }) }).then(r => r.json());
    if (!t.access_token) return res.status(400).json({ error: 'Discord sign-in failed. Try again.' });
    const me = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: `Bearer ${t.access_token}` } }).then(r => r.json());

    const guild = await client.guilds.fetch(GUILD_ID);
    const member = await guild.members.fetch(me.id).catch(() => null);
    if (!member) return res.status(403).json({ error: 'You need to be in the MMM Discord server to sign in.' });

    const handle = member.user?.username || me.username; // the Discord username (banner1234), not the server nickname
    console.log(`Sign-in: ${member.displayName} (@${handle}) has roles [${rolesOf(member).join(', ')}]`);
    const user = { userId: me.id, username: member.displayName || me.username, role: roleOf(member), roles: rolesOf(member),
      avatar: member.displayAvatarURL({ extension: 'png', size: 128 }), handle };
    const c = newCode();
    codes.set(me.id, { code: c, expires: Date.now() + 5 * 60 * 1000, user });
    tries.delete(me.id);
    let viaChannel = false;
    try {
      await member.send(`# MMM Official  App — Sign-in Code\n## ||${c}||\nThis code expires in **5 minutes** and only works once. If you didn't try to sign in, you can ignore this.`);
    } catch (dmErr) {
      // DMs closed: post the code in the staff channel and ping the person. Staff forward it. The message deletes itself after 5 minutes or as soon as the code is used.
      console.log(`DM closed for ${handle} (${dmErr.code || dmErr.message}) - posting the sign-in code in the fallback channel.`);
      const chId = process.env.DM_FALLBACK_CHANNEL || process.env.CHECKER_FALLBACK_CHANNEL;
      const ch = chId ? await client.channels.fetch(chId).catch(() => null) : null;
      if (!ch || !ch.isTextBased()) throw new Error('dm');
      const msg = await ch.send({ content: `<@${me.id}> your DMs are closed, so your MMM Official App sign-in code is here. **Staff: please forward this to ${handle} only.**\n## ||${c}||\nExpires in 5 minutes, works once. This message deletes itself.`, allowedMentions: { users: [me.id] } }).catch(() => { throw new Error('dm'); });
      viaChannel = true;
      const cur = codes.get(me.id); if (cur) cur.channelMsg = msg;
      setTimeout(() => msg.delete().catch(() => {}), 5 * 60 * 1000);
    }
    res.json({ userId: me.id, username: user.username, viaChannel });
  } catch (e) {
    console.error(e);
    res.status(e.message === 'dm' ? 403 : 500).json({ error: e.message === 'dm'
      ? "Couldn't DM you. Turn on DMs from server members and try again." : 'Sign-in failed. Try again.' });
  }
});

app.post('/auth/verify', (req, res) => {
  const { userId, code } = req.body;
  const entry = codes.get(userId);
  const n = (tries.get(userId) || 0) + 1; tries.set(userId, n);
  if (n > 5) { codes.delete(userId); return res.status(429).json({ error: 'Too many attempts. Sign in again.' }); }
  if (!entry || Date.now() > entry.expires) return res.status(400).json({ error: 'That code expired. Sign in again.' });
  if (String(code).toUpperCase() !== entry.code) return res.status(400).json({ error: 'Wrong code.' });
  entry.channelMsg?.delete().catch(() => {}); codes.delete(userId); // single use (and the channel copy, if there was one, is removed)
  res.json({ user: entry.user });
});

// ---------- voice channel (commentators overlay) ----------
// The bot joins the caster's voice channel so it can see WHO IS TALKING (the blue ring in the overlay).
// If a full voice connection fails (Discord now requires DAVE encryption), it falls back to just appearing in the
// channel: the member list still works, but there are no talking rings.
let vcOwner = null, vcChannel = null, vcConn = null;
const speaking = new Set();
const sendVoiceState = (guild, channelId) =>
  guild.shard.send({ op: 4, d: { guild_id: guild.id, channel_id: channelId, self_mute: true, self_deaf: false } });

async function connectVoice(guild, ch) {
  let conn = null;
  try {
    conn = joinVoiceChannel({ channelId: ch.id, guildId: guild.id, adapterCreator: guild.voiceAdapterCreator, selfDeaf: false, selfMute: true });
    await entersState(conn, VoiceConnectionStatus.Ready, 8000);
    audio.start(conn, client.user.id); // listens to each commentator separately (for the on-stream audio mix)
    conn.receiver.speaking.on('start', (id) => speaking.add(id));
    conn.receiver.speaking.on('end', (id) => speaking.delete(id));
    vcConn = conn;
    return 'full';
  } catch (e) {
    console.error('Full voice connection failed, using channel-only mode:', e.message);
    try { conn?.destroy(); } catch {}
    sendVoiceState(guild, ch.id);
    return 'basic';
  }
}

app.post('/vc/join', needKey, async (req, res) => {
  try {
    const uid = String(req.body.userId);
    if (vcChannel && vcOwner !== uid) return res.status(409).json({ error: 'The bot is already in use in another voice channel.' });
    const guild = await client.guilds.fetch(GUILD_ID);
    const ch = guild.voiceStates.cache.get(uid)?.channel;
    if (!ch) return res.status(400).json({ error: 'Join a voice channel in Discord first.' });
    audio.stop();
    if (vcConn) { try { vcConn.destroy(); } catch {} vcConn = null; }
    speaking.clear();
    const mode = await connectVoice(guild, ch);
    vcOwner = uid; vcChannel = ch.id;
    res.json({ channel: ch.name, mode });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not join the voice channel.' }); }
});

app.post('/vc/leave', needKey, async (req, res) => {
  try {
    if (vcChannel && String(req.body.userId) === vcOwner) {
      audio.stop();
      if (vcConn) { try { vcConn.destroy(); } catch {} vcConn = null; }
      else sendVoiceState(await client.guilds.fetch(GUILD_ID), null);
      speaking.clear(); vcOwner = null; vcChannel = null;
    }
  } catch (e) { console.error(e); }
  res.json({ ok: true });
});

// which commentators are heard on the stream (the Match Timer sends the full list of people who are switched OFF)
app.post('/vc/audio/mute', needKey, (req, res) => {
  if (String(req.body.userId) !== vcOwner) return res.status(403).json({ error: 'Not your voice session.' });
  audio.setMuted(req.body.muted);
  res.json({ ok: true });
});

app.get('/vc/members', needKey, async (req, res) => {
  if (!vcChannel) return res.status(404).json({ error: 'Not connected.' });
  const guild = await client.guilds.fetch(GUILD_ID);
  const ch = guild.channels.cache.get(vcChannel);
  if (!ch) return res.status(404).json({ error: 'Not connected.' });
  res.json({ channel: ch.name, members: [...ch.members.values()].filter(m => !m.user.bot)
    .map(m => ({ id: m.id, name: m.displayName, avatar: m.displayAvatarURL({ extension: 'png', size: 128 }), speaking: speaking.has(m.id) })) });
});

// ---------- YouTube: the bot holds ONE Google login so casters never sign in to Google ----------
// pasted values often carry spaces, quotes, a newline, or a leading NAME= : clean them
const envClean = (name) => String(process.env[name] || '').trim().replace(/^["']+|["']+$/g, '').replace(new RegExp('^' + name + '\\s*='), '').trim();
const refreshTokenClean = () => { const raw = envClean('GOOGLE_REFRESH_TOKEN'); const m = raw.match(/1\/\/[A-Za-z0-9_\-.~]+/); return m ? m[0] : raw; };
let ytCache = { token: null, exp: 0 };
async function ytToken() {
  if (ytCache.token && Date.now() < ytCache.exp - 60000) return ytCache.token;
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({
    client_id: envClean('GOOGLE_CLIENT_ID'), client_secret: envClean('GOOGLE_CLIENT_SECRET'),
    refresh_token: refreshTokenClean(), grant_type: 'refresh_token' }) });
  const j = await r.json();
  if (!r.ok) console.error(`Google token refresh failed (${j.error}): client id starts ${envClean('GOOGLE_CLIENT_ID').slice(0, 12)}..., token length ${refreshTokenClean().length}`);
  if (!r.ok) { const e = new Error('Google login failed: ' + (j.error_description || j.error)); e.code = j.error; throw e; }
  ytCache = { token: j.access_token, exp: Date.now() + j.expires_in * 1000 };
  return ytCache.token;
}
async function yt(method, endpoint, query, body) {
  const r = await fetch(`https://www.googleapis.com/youtube/v3/${endpoint}?${new URLSearchParams(query)}`, { method,
    headers: { Authorization: `Bearer ${await ytToken()}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json();
  if (!r.ok) { const e = new Error(j.error?.message || 'YouTube request failed'); e.reason = j.error?.errors?.[0]?.reason; throw e; }
  return j;
}
// turn YouTube / Google errors into plain instructions
function explainYt(e) {
  const m = String(e.message || '');
  if (e.code === 'invalid_grant' || /invalid_grant|expired or revoked/i.test(m))
    return 'Google rejected the stored login. Check: (1) Railway GOOGLE_CLIENT_ID + GOOGLE_CLIENT_SECRET are the SAME pair used to make the token, (2) you clicked Deploy after changing the variables, (3) the token was pasted with no spaces or quotes, (4) the Google app is "In production". See the bot logs for details.';
  if (e.code === 'invalid_client' || /invalid_client/i.test(m))
    return 'GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET in Railway is wrong. Use the pair that made the refresh token.';
  if (/Google login failed/i.test(m) && !process.env.GOOGLE_REFRESH_TOKEN) return 'GOOGLE_REFRESH_TOKEN is not set in Railway.';
  if (e.reason === 'liveStreamingNotEnabled' || /not enabled for live streaming/i.test(m))
    return 'This YouTube channel is not enabled for live streaming. Turn it on at youtube.com/features (it can take up to 24 hours).';
  if (e.reason === 'accessNotConfigured' || /has not been used in project|is disabled/i.test(m))
    return 'The YouTube Data API v3 is not enabled in your Google Cloud project. Enable it, wait a few minutes, then try again.';
  if (e.reason === 'quotaExceeded' || /quota/i.test(m)) return "YouTube's daily limit is used up. It resets at midnight Pacific time.";
  if (e.reason === 'insufficientPermissions' || /insufficient/i.test(m))
    return 'The Google login does not have YouTube permission. Run get-google-token.js again and allow YouTube.';
  return m || 'YouTube request failed';
}
const FIXED_DESCRIPTION = `WHAT AN AMAZING SCRIM FROM BOTH OF OUR INCREDIBLE TEAMS! 🔥

A HUGE thank you to our commentators, caster, and referee for making this match absolutely incredible to watch and play!

If you want to see more intense and competitive matches, make sure to SUBSCRIBE! You can also join our Discord for much more information, including how to apply a team to compete in MMM or even find a team to join!

🔗 Discord:  https://discord.gg/mmml

JOIN TODAY!

BE THE BEST AND ONLY THE BEST.`;
const tidy = (v, d) => String(v || d).replace(/[<>\n\r]/g, '').trim().slice(0, 30) || d;

app.post('/yt/start', needKey, async (req, res) => {
  try {
    const guild = await client.guilds.fetch(GUILD_ID);
    const member = await guild.members.fetch(String(req.body.userId)).catch(() => null);
    if (!member || !hasRole(member, CASTER)) return res.status(403).json({ error: 'Only casters can start a stream.' });
    const t1 = tidy(req.body.team1, 'Team 1'), t2 = tidy(req.body.team2, 'Team 2');
    const title = `${t1} vs ${t2} | Monke Monke Monke | ${tidy(req.body.round, 'Bracket Round 1')}`;

    let stream = (await yt('GET', 'liveStreams', { part: 'snippet,cdn', mine: 'true', maxResults: '10' })).items?.[0];
    if (!stream) stream = await yt('POST', 'liveStreams', { part: 'snippet,cdn' }, { snippet: { title: 'MMM Stream' },
      cdn: { frameRate: 'variable', ingestionType: 'rtmp', resolution: 'variable' } });
    const b = await yt('POST', 'liveBroadcasts', { part: 'snippet,status,contentDetails' }, {
      snippet: { title, description: FIXED_DESCRIPTION, scheduledStartTime: new Date(Date.now() + 60000).toISOString() },
      status: { privacyStatus: 'public', selfDeclaredMadeForKids: false },
      contentDetails: { enableAutoStart: true, enableAutoStop: true } });
    await yt('POST', 'liveBroadcasts/bind', { id: b.id, part: 'id,contentDetails', streamId: stream.id });
    const tr = await fetch(`https://www.googleapis.com/upload/youtube/v3/thumbnails/set?videoId=${b.id}&uploadType=media`, { method: 'POST',
      headers: { Authorization: `Bearer ${await ytToken()}`, 'Content-Type': 'image/png' }, body: fs.readFileSync(path.join(__dirname, 'thumbnail.png')) });

    // post the live link in the channel you set (LIVE_CHANNEL_ID); if none is set, in the voice channel's chat
    // Discord post:   @MatchPing   then a big heading "TEAM vs TEAM" that links to the live
    await guild.roles.fetch().catch(() => {});
    const pingRole = process.env.MATCH_PING_ROLE_ID ? guild.roles.cache.get(process.env.MATCH_PING_ROLE_ID)
      : guild.roles.cache.find(r => r.name.trim().toLowerCase() === 'matchping');
    const linkText = `${t1} vs ${t2}`.replace(/[\[\]()]/g, '');
    const liveMsg = `${pingRole ? `<@&${pingRole.id}>` : '@MatchPing'}\n# [${linkText}](https://www.youtube.com/watch?v=${b.id})`;
    const target = process.env.LIVE_CHANNEL_ID ? await client.channels.fetch(process.env.LIVE_CHANNEL_ID).catch(() => null)
      : (vcChannel ? guild.channels.cache.get(vcChannel) : null);
    if (target?.send) await target.send({ content: liveMsg, allowedMentions: { roles: pingRole ? [pingRole.id] : [] } }).catch(console.error);
    res.json({ title, url: `https://www.youtube.com/watch?v=${b.id}`, streamKey: stream.cdn.ingestionInfo.streamName, thumbOk: tr.ok });
  } catch (e) { console.error('YouTube start failed:', e.message, e.reason || e.code || ''); res.status(500).json({ error: explainYt(e) }); }
});

// ---------- app updates: the apps ask the bot, the bot reads your latest GitHub release ----------
// Attach BOTH files to each release: MMMOfficialApp.exe and MMMMatchTimer.exe. Set GITHUB_REPO (owner/name),
// plus GITHUB_TOKEN if the repo is private (the .exe files are then never public).
const ghHeaders = (accept) => ({ Accept: accept, 'User-Agent': 'mmm-bot', ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) });
let relCache = { at: 0, data: null };
async function latestRelease() {
  if (relCache.data && Date.now() - relCache.at < 60000) return relCache.data;
  if (!process.env.GITHUB_REPO) throw new Error('GITHUB_REPO is not set on the bot.');
  const r = await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPO}/releases/latest`, { headers: ghHeaders('application/vnd.github+json') });
  if (!r.ok) throw new Error(`Could not read the latest release (${r.status}).`);
  const j = await r.json();
  relCache = { at: Date.now(), data: { version: String(j.tag_name).replace(/^v/i, ''), notes: j.body || '', assets: j.assets || [] } };
  return relCache.data;
}
app.get('/update/latest', needKey, async (req, res) => {
  try { const r = await latestRelease(); res.json({ version: r.version, notes: r.notes }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/update/download', needKey, async (req, res) => {
  try {
    const { assets } = await latestRelease();
    const f = req.query.file;
    const asset = f === 'assets' ? assets.find(a => /sceneassets.*\.zip$/i.test(a.name))
      : assets.find(a => /\.exe$/i.test(a.name) && (f === 'timer' ? /matchtimer/i : /officialapp/i).test(a.name));
    if (!asset) return res.status(404).json({ error: `The latest release has no ${f === 'assets' ? 'MMMSceneAssets.zip' : f === 'timer' ? 'MMMMatchTimer.exe' : 'MMMOfficialApp.exe'} attached.` });
    const r = await fetch(asset.url, { headers: ghHeaders('application/octet-stream'), redirect: 'follow' });
    if (!r.ok) return res.status(500).json({ error: `Could not download the update (${r.status}).` });
    res.setHeader('Content-Type', 'application/octet-stream');
    if (asset.size) res.setHeader('Content-Length', asset.size);
    Readable.fromWeb(r.body).pipe(res);
  } catch (e) { if (!res.headersSent) res.status(500).json({ error: e.message }); }
});

// ---------- match channel + /line-up (feeds the app's Commentator Tools) ----------
const norm = (t) => String(t || '').toLowerCase().replace(/\s+/g, ' ').trim();
const LINEUP_FILE = path.join(__dirname, 'lineups.json');
const lineups = new Map(); // normalised team name -> { team, players: [] }
try { for (const [k, v] of Object.entries(JSON.parse(fs.readFileSync(LINEUP_FILE, 'utf8')))) lineups.set(k, v); } catch {}
const saveLineups = () => { try { fs.writeFileSync(LINEUP_FILE, JSON.stringify(Object.fromEntries(lineups))); } catch {} };

// The app asks for the commentators, team names, ref and caster found in MATCH_CHANNEL_ID, plus all saved line-ups.
app.post('/match/info', needKey, async (req, res) => {
  try {
    const guild = await client.guilds.fetch(GUILD_ID);
    const member = await guild.members.fetch(String(req.body.userId)).catch(() => null);
    if (!member || !hasRole(member, COMMENTATOR)) return res.status(403).json({ error: 'Only commentators can use Commentator Tools.' });
    if (!process.env.MATCH_CHANNEL_ID) return res.status(400).json({ error: 'MATCH_CHANNEL_ID is not set on the bot.' });
    const ch = await client.channels.fetch(process.env.MATCH_CHANNEL_ID).catch(() => null);
    if (!ch?.messages) return res.status(500).json({ error: 'The match channel was not found. Check MATCH_CHANNEL_ID and that the bot can see that channel.' });
    const out = { comm: [], team1: null, team2: null, ref: null, caster: null };
    const msgs = await ch.messages.fetch({ limit: 25 }); // newest first
    // Read every post that has match details AND its scheduled time. Scrims that already finished are skipped, so the script
    // always uses the next / current scrim (not an old one that happens to be the newest message).
    const windowMs = (Number(process.env.SCRIM_WINDOW_HOURS) || 3) * 3600 * 1000, now = Date.now();
    const cands = [];
    for (const m of msgs.values()) {
      const embeds = m.embeds.map(e => [e.title, e.description, ...(e.fields || []).map(f => `${f.name}: ${f.value}`)].filter(Boolean).join('\n')).join('\n');
      const o = { comm: [], team1: null, team2: null, ref: null, caster: null };
      parseMatchText(`${m.cleanContent}\n${embeds}`, o);
      if (!(o.team1 || o.team2 || o.comm.length || o.ref || o.caster)) continue;
      const t = extractTimes(`${m.content}\n${embeds}`);
      cands.push({ m, o, when: t.length ? t[0] * 1000 : null });
    }
    const live = cands.filter(x => x.when == null || x.when + windowMs > now);
    live.sort((x, y) => (x.when == null ? 1 : 0) - (y.when == null ? 1 : 0) || Math.abs((x.when ?? now) - now) - Math.abs((y.when ?? now) - now));
    const pick = live[0] || null;
    let used = null, usedWhen = null;
    if (pick) { Object.assign(out, pick.o); used = pick.m; usedWhen = pick.when ? new Date(pick.when).toISOString() : null; }
    const allFinished = !pick && cands.length > 0;
    const sample = used ? null : String(msgs.first()?.cleanContent || '(no text - is Message Content Intent on?)').slice(0, 140);
    res.json({ commentators: [out.comm[0] || null, out.comm[1] || null], team1: canonTeam(out.team1), team2: canonTeam(out.team2), ref: out.ref, caster: out.caster,
      channel: ch.name, found: !!used, sample, when: usedWhen, allFinished, lineups: Object.fromEntries([...lineups].map(([k, v]) => [k, v.players])) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not read the match channel.' }); }
});

const lineUpCommand = new SlashCommandBuilder().setName('line-up').setDescription('Set or view the players for a team')
  .addStringOption(o => o.setName('team').setDescription('Team name').setRequired(true))
  .addStringOption(o => o.setName('players').setDescription('Players separated by commas (type "clear" to remove). Leave empty to view.'));

client.on('interactionCreate', async (i) => {
  if (!i.isChatInputCommand() || i.commandName !== 'line-up') return;
  const team = i.options.getString('team', true).trim().slice(0, 40), raw = i.options.getString('players'), key = norm(team);
  if (raw === null) {
    const l = lineups.get(key);
    return i.reply(l ? { content: `**${l.team}** line-up: ${l.players.join(', ')}` } : { content: `No line-up saved for **${team}** yet.`, flags: MessageFlags.Ephemeral });
  }
  if (!i.member || !hasRole(i.member, [...CASTER, ...COMMENTATOR])) return i.reply({ content: 'Only casters and commentators can set a line-up.', flags: MessageFlags.Ephemeral });
  if (raw.trim().toLowerCase() === 'clear') { lineups.delete(key); saveLineups(); return i.reply(`Cleared the line-up for **${team}**.`); }
  const players = raw.split(/[,\n]/).map(p => p.trim().slice(0, 30)).filter(Boolean).slice(0, 10);
  if (!players.length) return i.reply({ content: 'List the players separated by commas.', flags: MessageFlags.Ephemeral });
  lineups.set(key, { team, players }); saveLineups();
  i.reply(`Saved the line-up for **${team}**: ${players.join(', ')}`);
});

// ---------- teams: names, colors (Google Sheet) and Discord role tracking ----------
// [full name, short name]. The bot understands BOTH everywhere (sheet rows, role names, the assignments channel).
const TEAMS = [
  ['ACID', 'ACID'], ['Get Hawked', 'HAWK'], ['Party Hat Pirates', 'PHP'], ['Cursed Kats', 'CK'], ['FEAR', 'FEAR'], ['Ruthless', 'RL'],
  ['Dare Devil', 'DD'], ['HOP', 'HOP'], ['Killer Dolphin', 'KD'], ['Yacer Yacer Yacer', 'YYY'], ['Faithfull Monkeys', 'FM'],
  ['Electronic Tree Troopers', 'ETT'], ['Angry Monkes', 'AM'], ['The European Monkeys', 'TEM'], ['Energy', 'NRG'], ['Zodiac', 'ZODI'],
  ['Zero Tolerance', 'ZT'], ['Gelato', 'GATO'], ['Suppression', 'SUP'], ['Overly Competitive Monkeys', 'OCM'], ['Speedy Monkeys Jay', 'SMJ'],
  ['Sleepy', 'SLPY'], ['Competitive Intelligence Agency', 'CIA'], ['EVNY', 'EVNY'], ['Sexy Gorillas', 'SG'], ['Pure', 'Pure'],
  ['Varsity', 'VAR'], ['Fate', 'Fate']
];
const normKey = (t) => String(t || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
const ALIASES = { hawked: 'Get Hawked', gethawk: 'Get Hawked' }; // other spellings people type -> the real team (its short name is then HAWK)
const canonTeam = (name) => { if (!name) return name; let k = normKey(name); if (ALIASES[k]) k = normKey(ALIASES[k]); const t = TEAMS.find(([f, sh]) => normKey(f) === k || normKey(sh) === k); return t ? t[0] : name; };

function parseCsv(text) {
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cur); cur = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); cur = ''; rows.push(row); row = []; }
    else cur += c;
  }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  return rows;
}
// Column A = team name (full OR short), Column B = hex color. The sheet must be shared as "Anyone with the link can view".
async function loadSheetColors() {
  const id = process.env.TEAMS_SHEET_ID || '1aSA3Etwlnjt_33G7Dn_356YcCmRuC8za9uI8PGvLgBw', gid = process.env.TEAMS_SHEET_GID || '0';
  const r = await fetch(`https://docs.google.com/spreadsheets/d/${id}/export?format=csv&gid=${gid}`, { signal: AbortSignal.timeout(8000) });
  const text = await r.text();
  if (!r.ok || /^\s*</.test(text)) throw new Error('the sheet is not shared publicly (set it to "Anyone with the link can view")');
  const colors = new Map();
  for (const [a, b] of parseCsv(text)) {
    const hex = String(b || '').trim();
    if (a && /^#?[0-9a-f]{6}$/i.test(hex)) colors.set(normKey(a), hex.startsWith('#') ? hex.toLowerCase() : '#' + hex.toLowerCase());
  }
  return colors;
}

let teamCache = { at: 0, data: null }; const lastStatus = new Map(); let membersLoaded = false;
async function notifyTeam(t) {
  const text = `⚠️ Team **${t.name}** was ${t.status === 'deleted' ? 'deleted' : 'disbanded'} (its Discord role ${t.status === 'deleted' ? 'is gone' : 'has no members'}). It was removed from the Match Timer team list.`;
  console.log(text);
  if (process.env.TEAM_LOG_CHANNEL_ID) { const ch = await client.channels.fetch(process.env.TEAM_LOG_CHANNEL_ID).catch(() => null); if (ch?.send) await ch.send(text).catch(console.error); }
}
async function getTeams(force = false) {
  if (!force && teamCache.data && Date.now() - teamCache.at < 60000) return teamCache.data;
  let colors = new Map(), sheetError = null;
  try { colors = await loadSheetColors(); } catch (e) { sheetError = e.message; console.error('Teams sheet:', e.message); }
  const guild = await client.guilds.fetch(GUILD_ID);
  await guild.roles.fetch();
  if (!membersLoaded) { await guild.members.fetch(); membersLoaded = true; } // once; the gateway keeps the cache up to date
  const list = TEAMS.map(([name, short]) => {
    const keys = [normKey(name), normKey(short)];
    const role = guild.roles.cache.find(r => keys.includes(normKey(r.name)));
    const status = !role ? 'deleted' : role.members.size === 0 ? 'disbanded' : 'active';
    return { name, short, color: colors.get(normKey(name)) || colors.get(normKey(short)) || null, status };
  });
  // If NO team role matches at all, the role names don't follow the team names, so don't hide anything.
  const tracked = list.some(t => t.status !== 'deleted');
  for (const t of list) {
    const prev = lastStatus.get(t.name);
    if (tracked && prev === 'active' && t.status !== 'active') notifyTeam(t).catch(console.error);
    lastStatus.set(t.name, t.status);
  }
  teamCache = { at: Date.now(), data: { teams: list, tracked, sheetError } };
  return teamCache.data;
}
app.get('/teams', needKey, async (req, res) => {
  try {
    // answer instantly from the cache and refresh in the background, so the app never waits on Discord or the sheet
    if (req.query.refresh === '1') await getTeams(true);
    else if (teamCache.data && Date.now() - teamCache.at > 60000) getTeams(true).catch(() => {});
    const d = teamCache.data || await Promise.race([getTeams(), new Promise(r => setTimeout(() => r(null), 8000))]);
    if (!d) return res.json({ teams: TEAMS.map(([name, short]) => ({ name, short, color: null })), tracked: false, sheetError: 'still loading, try Reload in a moment', removed: [] });
    const visible = d.tracked ? d.teams.filter(t => t.status === 'active') : d.teams;
    res.json({ teams: visible.map(({ name, short, color }) => ({ name, short, color })), tracked: d.tracked, sheetError: d.sheetError,
      removed: d.tracked ? d.teams.filter(t => t.status !== 'active').map(t => ({ name: t.name, status: t.status })) : [] });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not load the teams.' }); }
});
client.on('roleDelete', () => { teamCache.at = 0; getTeams(true).catch(() => {}); }); // a team role was deleted: re-check right away

// ---------- standings ----------
// W / L / total points come from a Discord channel (STANDINGS_CHANNEL_ID). One line per team, newest line wins, e.g.:
//     Pure 1-1- +2 Diff        ->  Pure: 1 win, 1 loss, +2 = 2 total points
// Logos: an optional sheet tab (STANDINGS_SHEET_GID, column A team, column E logo image URL), else the team role's icon, else initials.
// Seed = rank by wins, then total points. Teams with no line yet show 0-0.
let standCache = { at: 0, data: null };
async function channelStandings() {
  const ch = await client.channels.fetch(process.env.STANDINGS_CHANNEL_ID).catch(() => null);
  if (!ch?.messages) throw new Error('The standings channel was not found (check STANDINGS_CHANNEL_ID and that the bot can read it).');
  const msgs = await ch.messages.fetch({ limit: 50 }); // newest first
  const seen = new Map();
  for (const m of msgs.values()) {
    const embeds = m.embeds.map(e => [e.title, e.description, ...(e.fields || []).map(f => `${f.name}: ${f.value}`)].filter(Boolean).join('\n')).join('\n');
    for (const raw of `${m.cleanContent}\n${embeds}`.split(/\r?\n/)) {
      const line = raw.replace(/[*_`~|>]/g, '').replace(/^[^\p{L}\p{N}]+/u, '').trim();
      const mm = line.match(/^(?:\d+[.)]\s*)?(.+?)\s+(\d+)\s*-\s*(\d+)(?:-(?=[\s+\-\d]))?\s*([+-]?\d+)\s*(?:diff|pts|points)?\s*$/i);
      if (!mm) continue;
      const full = canonTeam(mm[1].trim()), key = normKey(full);
      if (!seen.has(key)) seen.set(key, { name: full, wins: Number(mm[2]), losses: Number(mm[3]), points: Number(mm[4]) });
    }
  }
  return [...seen.values()];
}
// W/L come from the scores channel: every message is one match like "Pure 3-2 Energy" / "Pure 3 - 2 Energy" / "Pure vs Energy 3-2".
// The team with the higher score gets the win, the other the loss. Falls back to the standings channel's W-L if nothing is readable.
const SCORES_CHANNEL = () => process.env.SCORES_CHANNEL_ID || '1475485766850449489';
// Finds two team names (full or short name) and a score pair like 5-3 anywhere in the text. The first number belongs to the first team named.
function readMatch(text) {
  const names = [];
  for (const [full, short] of TEAMS) for (const n of new Set([full, short])) names.push([n, full]);
  names.push(['HAWKED', 'Get Hawked']);
  names.sort((x, y) => y[0].length - x[0].length); // longest first so "Get Hawked" wins over a shorter match
  const found = [];
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const flat = text.replace(/[*_`~|>]/g, ' ');
  for (const [n, full] of names) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}])${esc(n).replace(/\s+/g, '\\s+')}(?![\\p{L}\\p{N}])`, 'giu');
    let m; while ((m = re.exec(flat))) found.push({ at: m.index, end: m.index + m[0].length, full });
  }
  found.sort((x, y) => x.at - y.at);
  const teams = []; let last = -1;
  for (const f of found) { if (f.at < last) continue; last = f.end; if (!teams.some(x => x.full === f.full)) teams.push(f); }
  if (teams.length < 2) return null;
  const sm = flat.match(/(?<![\d.])(\d{1,3})\s*(?:-|–|—|:|to)\s*(\d{1,3})(?![\d.])/i);
  if (!sm) return null;
  const sa = +sm[1], sb = +sm[2];
  if (sa === sb) return null;
  const [a, b] = teams;
  return sa > sb ? { winner: a.full, loser: b.full } : { winner: b.full, loser: a.full };
}
let scoresInfo = null;
async function channelScores() {
  const ch = await client.channels.fetch(SCORES_CHANNEL()).catch((e) => { console.error('Scores channel fetch:', e.message); return null; });
  if (!ch?.messages) throw new Error('The scores channel was not found (check SCORES_CHANNEL_ID and that the bot can see it).');
  const res = new Map(); let unread = 0, matches = 0, total = 0; const samples = [];
  let before;
  for (let page = 0; page < 5; page++) { // up to 500 messages
    const msgs = await ch.messages.fetch({ limit: 100, ...(before ? { before } : {}) });
    if (!msgs.size) break;
    before = msgs.last().id; total += msgs.size;
    for (const m of msgs.values()) {
      const embeds = m.embeds.map(e => [e.title, e.description, ...(e.fields || []).map(f => `${f.name} ${f.value}`)].filter(Boolean).join('\n')).join('\n');
      const text = `${m.cleanContent}\n${embeds}`;
      if (!text.trim()) continue;
      let r = null;
      for (const line of text.split(/\r?\n/)) { r = readMatch(line); if (r) break; }
      if (!r) r = readMatch(text.replace(/\r?\n/g, ' '));
      if (!r) { unread++; if (samples.length < 4) samples.push(text.replace(/\s+/g, ' ').slice(0, 120)); continue; }
      for (const [n, k] of [[r.winner, 'wins'], [r.loser, 'losses']]) { const x = res.get(normKey(n)) || { wins: 0, losses: 0 }; x[k]++; res.set(normKey(n), x); }
      matches++;
    }
    if (msgs.size < 100) break;
  }
  scoresInfo = { total, matches, unread, samples, at: Date.now() };
  console.log(`Scores channel: read ${total} messages, ${matches} matches understood, ${unread} not understood`);
  if (unread) console.log('Scores channel - examples I could not read:', JSON.stringify(samples));
  if (!total) console.log('Scores channel: 0 messages visible. The bot needs View Channel + Read Message History in that channel.');
  return res;
}
async function sheetLogos() {
  const gid = process.env.STANDINGS_SHEET_GID;
  if (!gid) return new Map();
  const id = process.env.STANDINGS_SHEET_ID || process.env.TEAMS_SHEET_ID || '1aSA3Etwlnjt_33G7Dn_356YcCmRuC8za9uI8PGvLgBw';
  const r = await fetch(`https://docs.google.com/spreadsheets/d/${id}/export?format=csv&gid=${gid}`, { signal: AbortSignal.timeout(8000) });
  const text = await r.text();
  if (!r.ok || /^\s*</.test(text)) throw new Error('the standings sheet is not shared publicly');
  const m = new Map();
  for (const row of parseCsv(text)) { const img = String(row[4] || '').trim(); if (row[0] && /^https?:\/\//i.test(img)) m.set(normKey(canonTeam(row[0].trim())), img); }
  return m;
}
async function loadStandings() {
  if (standCache.data && Date.now() - standCache.at < 60000) return standCache.data;
  const guild = await client.guilds.fetch(GUILD_ID); await guild.roles.fetch();
  const logos = await sheetLogos().catch(e => { console.error('Standings logos:', e.message); return new Map(); });
  const got = new Map(process.env.STANDINGS_CHANNEL_ID
    ? (await channelStandings().catch(e => { console.error('Standings (diff) channel:', e.message); return []; })).map(r => [normKey(r.name), r])
    : []); // total points (diff) are optional; wins and losses come from the scores channel
  const scores = await channelScores().catch(e => { console.error('Scores:', e.message); return new Map(); });
  const rows = TEAMS.map(([name, short]) => {
    const g = got.get(normKey(name)) || { wins: 0, losses: 0, points: 0 };
    const sc = scores.size ? (scores.get(normKey(name)) || { wins: 0, losses: 0 }) : g; // scores channel wins when it has anything readable
    const r = { wins: sc.wins, losses: sc.losses, points: g.points };
    const role = guild.roles.cache.find(x => [normKey(name), normKey(short)].includes(normKey(x.name)));
    return { name, short, wins: r.wins, losses: r.losses, points: r.points, logo: logos.get(normKey(name)) || role?.iconURL({ extension: 'png', size: 128 }) || null };
  });
  rows.sort((x, y) => y.wins - x.wins || y.points - x.points || x.name.localeCompare(y.name));
  rows.forEach((x, i) => { x.seed = i + 1; });
  standCache = { at: Date.now(), data: rows };
  return rows;
}
app.get('/standings', needKey, async (req, res) => {
  try { if (req.query.refresh === '1') standCache.at = 0; res.json({ rows: await loadStandings() }); }
  catch (e) { console.error('Standings:', e.message); res.status(500).json({ error: e.message }); }
});


// ---------- /send-app-message: posts the MMM Officials App announcement + a one-time download button ----------
// Only APP_MESSAGE_OWNER_ID (Banner) can run it. APP_MESSAGE_CHANNEL_ID is where it posts (or pick a channel in the command).
const APP_OWNER = process.env.APP_MESSAGE_OWNER_ID || '1101643714033623120';
const APP_COLOR = 0x00b0fc;
const DL_ROLES = ['caster', 'head caster', 'commentator', 'head commentator'];
const PUBLIC_URL = (process.env.PUBLIC_URL || 'https://mmm-helper-production.up.railway.app').replace(/\/+$/, '');
const dlTokens = new Map(); // token -> { uid, expires }
const roleIdByName = (n) => (ROLES.find(([name]) => name.toLowerCase() === n) || [])[1];
const checkCommand = new SlashCommandBuilder().setName('scores-check').setDescription('Owner only: show what the bot reads from the scores channel').setDefaultMemberPermissions('0');
const sendAppCommand = new SlashCommandBuilder().setName('send-app-message').setDescription('Post the MMM Officials App announcement')
  .addChannelOption(o => o.setName('channel').setDescription('Channel to post in (default: APP_MESSAGE_CHANNEL_ID)').addChannelTypes(ChannelType.GuildText, ChannelType.GuildAnnouncement))
  .setDefaultMemberPermissions('0'); // hidden from everyone except server admins; the bot also checks the user ID

client.on('interactionCreate', async (i) => {
  try {
    if (i.isChatInputCommand() && i.commandName === 'scores-check') {
      if (i.user.id !== APP_OWNER) return i.reply({ content: 'You can’t use this command.', flags: MessageFlags.Ephemeral });
      await i.deferReply({ flags: MessageFlags.Ephemeral });
      standCache.at = 0;
      let rows = [], err = '';
      try { rows = await loadStandings(); } catch (e) { err = e.message; }
      const s = scoresInfo;
      const top = rows.slice(0, 6).map(r => `#${r.seed} ${r.short} ${r.wins}-${r.losses} (${r.points} pts)`).join('\n') || 'none';
      return i.editReply(`**Scores channel:** <#${SCORES_CHANNEL()}>\n` +
        (s ? `Read **${s.total}** messages -> **${s.matches}** understood, **${s.unread}** not understood.\n${s.samples.length ? 'Examples I could not read:\n' + s.samples.map(x => '> ' + x).join('\n') : ''}` : 'Could not read the channel (check the bot can see it).') +
        `\n**Diff channel (points):** ${process.env.STANDINGS_CHANNEL_ID ? `<#${process.env.STANDINGS_CHANNEL_ID}>` : 'NOT SET - add STANDINGS_CHANNEL_ID on Railway to get total points'}\n` +
        (err ? `**Error:** ${err}\n` : '') + `**Top of the standings now:**\n${top}`);
    }
    if (i.isChatInputCommand() && i.commandName === 'send-app-message') {
      if (i.user.id !== APP_OWNER) return i.reply({ content: 'You can’t use this command.', flags: MessageFlags.Ephemeral });
      const ch = i.options.getChannel('channel') || (process.env.APP_MESSAGE_CHANNEL_ID ? await client.channels.fetch(process.env.APP_MESSAGE_CHANNEL_ID).catch(() => null) : null);
      if (!ch?.send) return i.reply({ content: 'Pick a channel in the command, or set APP_MESSAGE_CHANNEL_ID on the bot.', flags: MessageFlags.Ephemeral });
      const pingIds = ['head caster', 'caster', 'head commentator', 'commentator'].map(roleIdByName).filter(Boolean);
      const pings = pingIds.map(r => `<@&${r}>`).join(' ');
      // Components V2: one container (looks like an embed, with the #00b0fc bar) that holds the text AND the button. Role pings inside it really ping.
      const container = new ContainerBuilder().setAccentColor(APP_COLOR)
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(
`# <:MMMSZN11:1575380922537214042>  MMMOFFICIALS APP
${pings || '@Head Caster @Caster @Head Commentator @Commentator'}

We’re introducing the MMMOfficials App! This app includes the tools and resources you need as a MMM official, whether you're a caster, or commentator.

## 📌 WHAT YOU NEED TO KNOW
• The app includes everything you need for your role as a MMM official
• CASTERS: This app is REQUIRED. You must have it installed, as this is where you will load the OBS Scenes for casting
• The app is currently available as a .exe for Windows ONLY
• Support for other operating systems may come in the future

## 📥 HOW TO DOWNLOAD
Click the button below to receive a link to download the MMM Officials App.

If you're a caster, make sure to download and set up the app before your next cast. All casters are expected to have it ready to use!`))
        .addSeparatorComponents(new SeparatorBuilder().setSpacing(SeparatorSpacingSize.Small).setDivider(true))
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(
`## 📥 MMM Officials App
Click below to get a one-time download link. Requires Caster, Head Caster, Commentator, or Head Commentator.`))
        .addActionRowComponents(new ActionRowBuilder().addComponents(new ButtonBuilder().setCustomId('dl_app').setLabel('Click to download Official App').setStyle(ButtonStyle.Primary)));
      await ch.send({ components: [container], flags: MessageFlags.IsComponentsV2, allowedMentions: { roles: pingIds } });
      return i.reply({ content: `Posted in <#${ch.id}>.`, flags: MessageFlags.Ephemeral });
    }
    if (i.isButton() && i.customId === 'dl_app') {
      const names = new Set([...rolesOf(i.member), ...i.member.roles.cache.map(r => r.name.trim())].map(x => x.toLowerCase()));
      if (!DL_ROLES.some(r => names.has(r))) return i.reply({ content: 'The app is only for Casters, Head Casters, Commentators and Head Commentators.', flags: MessageFlags.Ephemeral });
      for (const [k, v] of dlTokens) if (v.expires < Date.now()) dlTokens.delete(k);
      const token = crypto.randomBytes(24).toString('hex');
      dlTokens.set(token, { uid: i.user.id, expires: Date.now() + 10 * 60 * 1000 });
      console.log(`App download link made for ${i.user.tag}`);
      return i.reply({ content: 'Here is your one-time download link (it works once and expires in 10 minutes):', flags: MessageFlags.Ephemeral,
        components: [new ActionRowBuilder().addComponents(new ButtonBuilder().setLabel('Download MMMOfficialApp.exe').setStyle(ButtonStyle.Link).setURL(`${PUBLIC_URL}/dl/${token}`))] });
    }
  } catch (e) { console.error('send-app-message:', e.message); }
});

// ---------- public pages (Google asks for a homepage + privacy policy URL before an app can go "In production") ----------
const pageHtml = (title, body) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><body style="font-family:Segoe UI,Arial,sans-serif;background:#080c14;color:#e8eefc;max-width:720px;margin:60px auto;padding:0 20px;line-height:1.6"><h1 style="color:#00b0fc">${title}</h1>${body}</body>`;
app.get('/', (req, res) => res.type('html').send(pageHtml('MMM Official App', '<p>The MMM Official App is a tool for officials (casters and commentators) of the Monke Monke Monke League, a Gorilla Tag league. It helps set up broadcasts, including creating the league\'s YouTube live stream.</p><p>Discord: <a style="color:#00b0fc" href="https://discord.gg/mmml">discord.gg/mmml</a> &middot; <a style="color:#00b0fc" href="/privacy">Privacy Policy</a></p>')));
app.get('/privacy', (req, res) => res.type('html').send(pageHtml('Privacy Policy', '<p>Last updated: November 2026.</p><p>The MMM Official App is used only by officials of the Monke Monke Monke League.</p><h3>What we use</h3><ul><li><b>Discord:</b> your Discord user ID, display name, avatar and server roles, to sign you in and show the right tools.</li><li><b>YouTube:</b> the league\'s own YouTube account is connected once by the league owner. The app uses it only to create and update the league\'s live broadcasts (title, description, thumbnail). It does not read or store the personal data of viewers.</li></ul><h3>What we do not do</h3><p>We do not sell or share your data, and we do not use Google user data for advertising. Data is kept only as long as needed to run the league\'s broadcasts.</p><h3>Contact</h3><p>Questions or removal requests: message the league owner on Discord at <a style="color:#00b0fc" href="https://discord.gg/mmml">discord.gg/mmml</a>.</p>')));

// The link opens a small page that stays open (so you can SEE what happened) and starts the download from /dl/<code>/file
app.get('/dl/:token', (req, res) => {
  const ok = dlTokens.get(req.params.token)?.expires > Date.now();
  console.log(`/dl page opened (${req.method}) - link ${ok ? 'valid' : 'invalid or used'}`);
  res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.setHeader('Cache-Control', 'no-store');
  if (!ok) return res.status(410).send('<body style="font-family:sans-serif;background:#080c14;color:#fff;text-align:center;padding-top:80px"><h2>This download link was already used or has expired.</h2><p>Click the button in Discord again to get a new one.</p></body>');
  const f = `/dl/${req.params.token}/file`;
  res.send(`<body style="font-family:sans-serif;background:#080c14;color:#fff;text-align:center;padding-top:80px"><h2>Your MMM Officials App download is starting…</h2><p>If nothing happens in a few seconds, <a style="color:#00b0fc" href="${f}">click here to download MMMOfficialApp.exe</a>.</p><p style="opacity:.6">If your browser says the file is not commonly downloaded, choose Keep. You can close this tab afterwards.</p><script>setTimeout(function(){location.href='${f}'},800)</script></body>`);
});
app.get('/dl/:token/file', async (req, res) => {
  console.log(`/dl file requested (${req.method})`);
  const t = dlTokens.get(req.params.token);
  if (!t || t.expires < Date.now()) return res.status(410).send('This download link was already used or has expired. Click the button in Discord again to get a new one.');
  if (req.method === 'HEAD') return res.status(200).end(); // link previews / scanners must not use up the link
  try {
    const { assets } = await latestRelease();
    const asset = assets.find(a => /\.exe$/i.test(a.name) && /officialapp/i.test(a.name));
    if (!asset) { console.error('/dl: latest release has no MMMOfficialApp.exe'); return res.status(404).send('The app is not available yet: the latest release has no MMMOfficialApp.exe attached.'); }
    // GitHub answers with a short-lived signed link to the file: send the browser straight there, so the 60+ MB never has to pass through Railway
    const first = await fetch(asset.url, { headers: ghHeaders('application/octet-stream'), redirect: 'manual' });
    const loc = first.headers.get('location');
    if (first.status >= 300 && first.status < 400 && loc) { dlTokens.delete(req.params.token); console.log('/dl: redirecting to the release file'); return res.redirect(302, loc); }
    const r = first.ok ? first : await fetch(asset.url, { headers: ghHeaders('application/octet-stream'), redirect: 'follow' });
    if (!r.ok) { console.error('/dl: GitHub answered', r.status); return res.status(500).send(`Could not download the app (GitHub said ${r.status}). Tell Banner.`); }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="MMMOfficialApp.exe"');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Encoding', 'identity');
    if (asset.size) res.setHeader('Content-Length', asset.size);
    res.on('finish', () => dlTokens.delete(req.params.token)); // the link is used up only once the whole file was sent
    Readable.fromWeb(r.body).on('error', e => { console.error('/dl stream:', e.message); res.destroy(); }).pipe(res);
  } catch (e) { console.error('/dl:', e.message); if (!res.headersSent) res.status(500).send('Download failed: ' + e.message); }
});

// ---------- Checker Tools: casters send a player the MMM Auto Checker, the report comes back to the caster's app ----------
// Casters/Head Casters only. The player is told exactly what the checker does, runs it themselves as admin, and enters the code from the DM.
const checks = new Map(); // code -> { target, requester, platform, expires, report }
const newCheckCode = () => crypto.randomBytes(4).toString('hex').toUpperCase();
app.post('/checker/send', needKey, async (req, res) => {
  try {
    const { userId, targetId, platform } = req.body || {};
    const phase = (req.body || {}).phase === 'after' ? 'after' : 'before';
    const phaseName = phase === 'after' ? 'After Checks' : 'Before Checks';
    const guild = await client.guilds.fetch(GUILD_ID);
    const me = userId ? await guild.members.fetch(String(userId)).catch(() => null) : null;
    if (!me || !hasRole(me, CHECKER)) return res.status(403).json({ error: 'Checker Tools are only for Checkers and Head Checkers.' });
    if (!/^\d{15,22}$/.test(String(targetId || ''))) return res.status(400).json({ error: 'Enter the Discord ID of the player (numbers only).' });
    if (!['steam', 'quest'].includes(platform)) return res.status(400).json({ error: 'Pick Steam or Quest.' });
    const questUrl = process.env.QUEST_CHECKER_URL;
    if (platform === 'quest' && !questUrl) return res.status(400).json({ error: 'The Quest checker is not available yet.' });
    const user = await client.users.fetch(String(targetId)).catch(() => null);
    if (!user) return res.status(404).json({ error: 'No Discord user with that ID.' });
    for (const [k, v] of checks) if (v.expires < Date.now()) checks.delete(k);
    const code = newCheckCode();
    const text = platform === 'quest'
      ? `**MMM Auto Checker - ${phaseName}**\nPlease download this on your headset and run it.\nYour check code: **${code}**`
      : `**MMM Auto Checker - ${phaseName}**\nPlease download this and run it. It needs to be run as administrator.\nYour check code: **${code}** (the program will ask for it).\nIt lists the Gorilla Tag mods/plugins, injectors and programs on your PC and shows you exactly what it will send before it sends anything.`;
    const url = platform === 'quest' ? questUrl : `${PUBLIC_URL}/checker/exe/${code}`;
    const container = new ContainerBuilder().setAccentColor(0x00b0fc)
      .addTextDisplayComponents(new TextDisplayBuilder().setContent(text))
      .addSeparatorComponents(new SeparatorBuilder().setSpacing(SeparatorSpacingSize.Small))
      .addActionRowComponents(new ActionRowBuilder().addComponents(new ButtonBuilder().setLabel(platform === 'quest' ? 'Download for Quest' : 'Download MMMAutoChecker.exe').setStyle(ButtonStyle.Link).setURL(url)));
    let viaChannel = false;
    try { await user.send({ flags: MessageFlags.IsComponentsV2, components: [container] }); }
    catch (dmErr) {
      // DMs closed: post the same message in the staff channel (CHECKER_FALLBACK_CHANNEL) and ping the player, so staff can forward it
      console.log(`Checker DM to ${user.username} failed (${dmErr.code || dmErr.message}) - DM closed. Trying the fallback channel.`);
      const chId = process.env.CHECKER_FALLBACK_CHANNEL;
      const ch = chId ? await client.channels.fetch(chId).catch(() => null) : null;
      if (!ch || !ch.isTextBased()) return res.status(502).json({ error: `Couldn't DM ${user.username} (their DMs are closed), and no fallback channel is set. Add CHECKER_FALLBACK_CHANNEL (a channel ID) on Railway, or ask them to open DMs.` });
      const pingBox = new ContainerBuilder().setAccentColor(0x00b0fc)
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(`<@${user.id}> - your DMs are closed, so your check is posted here. **Staff: please forward this message to ${user.username}.**\n\n${text}`))
        .addSeparatorComponents(new SeparatorBuilder().setSpacing(SeparatorSpacingSize.Small))
        .addActionRowComponents(new ActionRowBuilder().addComponents(new ButtonBuilder().setLabel(platform === 'quest' ? 'Download for Quest' : 'Download MMMAutoChecker.exe').setStyle(ButtonStyle.Link).setURL(url)));
      try { await ch.send({ flags: MessageFlags.IsComponentsV2, components: [pingBox], allowedMentions: { users: [user.id] } }); }
      catch (e2) { return res.status(502).json({ error: `Couldn't DM ${user.username} and couldn't post in the fallback channel (${e2.message}). Check the bot can view and send in that channel.` }); }
      viaChannel = true;
    }
    checks.set(code, { downloads: 0, target: user.id, requester: String(userId), platform, phase, expires: Date.now() + 2 * 60 * 60 * 1000, report: null });
    console.log(`Checker sent to ${user.username} by ${me.user.username} (${platform})${viaChannel ? ' via the fallback channel' : ''}`);
    res.json({ code, username: user.username, phase, viaChannel });
  } catch (e) { console.error('/checker/send', e); res.status(500).json({ error: e.message }); }
});
app.get('/checker/info', (req, res) => { const c = checks.get(String(req.query.code || '').toUpperCase()); if (!c || c.expires < Date.now()) return res.status(404).json({ error: 'That code is not valid (or it expired).' }); c.joined = true; c.expires = Math.max(c.expires, Date.now() + 10 * 60 * 60 * 1000); res.json({ phase: c.phase === 'after' ? 'After Checks' : 'Before Checks' }); });
// The player's program uploads its report here with the code from the DM. The code works once.
// Defense in depth: the checker already strips personal details; this removes anything that slipped through before it is stored or shown.
const scrub = (t) => String(t || '')
  .replace(/([A-Za-z]:\\Users\\)[^\\\/:*?"<>|\r\n]+/gi, '$1<user>')
  .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>')
  .replace(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, '<mac>')
  .replace(/\b7656119\d{10}\b/g, '<steamid>');
app.post('/checker/report', express.text({ type: '*/*', limit: '6mb' }), (req, res) => {
  const code = String(req.query.code || '').toUpperCase();
  const c = checks.get(code);
  if (!c || c.expires < Date.now()) return res.status(404).json({ error: 'That code is not valid (or it expired). Ask the caster to send a new one.' });
  if (c.report && req.query.final !== '1') return res.status(409).json({ error: 'That code was already used.' });
  c.report = scrub(String(req.body || '').slice(0, 5_000_000)); c.at = Date.now(); if (req.query.final === '1') c.finalAt = Date.now();
  console.log(`Checker report received (${c.report.length} chars)`);
  res.json({ ok: true });
  // the official who sent the check also gets a private DM: the Pass line, the reasons and the (redacted) report as a file
  if (req.query.final === '1' || !c.dmSent) {
    c.dmSent = true;
    (async () => {
      try {
        const who = await client.users.fetch(c.requester);
        const head = c.report.split('\n').filter(l => /^Pass:|^  - /.test(l)).slice(0, 25).join('\n');
        await who.send({ content: `**MMM Auto Checker - ${c.phase === 'after' ? 'After' : 'Before'} Checks** result for <@${c.target}>${req.query.final === '1' ? ' (final)' : ''}\n\`\`\`\n${head.slice(0, 1500)}\n\`\`\``, files: [new AttachmentBuilder(Buffer.from(c.report, 'utf8'), { name: 'MMM_check_report.txt' })] });
      } catch (e) { console.error('checker DM:', e.message); }
    })();
  }
});
// live dashboard lines from the running checker (can be sent many times), and the league's approved configuration for it
app.post('/checker/status', express.text({ type: '*/*', limit: '100kb' }), (req, res) => {
  const c = checks.get(String(req.query.code || '').toUpperCase());
  if (!c || c.expires < Date.now()) return res.status(404).json({ error: 'Invalid code.' });
  c.live = scrub(String(req.body || '').slice(0, 20000)); res.json({ ok: true, over: !!c.over });
});
// Set these Railway variables (all optional):
//  CHECKER_APPROVED_SHA256  comma-separated SHA-256 hashes of approved plugin/DLL files
//  CHECKER_GAME_FILES       JSON {"Gorilla Tag_Data/Managed/Assembly-CSharp.dll":"<sha256>"}  (files that must be unmodified)
//  CHECKER_STEAMVR_SETTINGS JSON {"steamvr":{"supersampleScale":1.0}}  (the values MMM wants)
//  CHECKER_ADMIN_CODE       code only MMM administrators know (approve/restore items)
app.get('/checker/policy', (req, res) => {
  const c = checks.get(String(req.query.code || '').toUpperCase());
  if (!c || c.expires < Date.now()) return res.status(404).json({ error: 'Invalid code.' });
  const json = (v) => { try { return v ? JSON.parse(v) : {}; } catch { return {}; } };
  res.json({
    approvedSha256: (process.env.CHECKER_APPROVED_SHA256 || '').split(',').map(x => x.trim()).filter(Boolean),
    gameFiles: json(process.env.CHECKER_GAME_FILES),
    steamvr: json(process.env.CHECKER_STEAMVR_SETTINGS),
    adminHash: process.env.CHECKER_ADMIN_CODE ? crypto.createHash('sha256').update(process.env.CHECKER_ADMIN_CODE).digest('hex').toUpperCase() : ''
  });
});
app.get('/checker/result', needKey, (req, res) => {
  const c = checks.get(String(req.query.code || '').toUpperCase());
  if (!c || c.requester !== String(req.query.userId || '')) return res.status(404).json({ error: 'No such check.' });
  res.json({ status: c.report ? 'done' : 'waiting', report: c.report, phase: c.phase, live: c.live || null, over: !!c.over, final: !!c.finalAt, target: c.target });
  if (c.over && c.finalAt && req.query.ack === '1') checks.delete(String(req.query.code || '').toUpperCase()); // the official has it; nothing is kept on the server
});
// Scrim Over: tells the player's checker to send its final report and remove itself. Only the official who sent the check can do it.
app.post('/checker/over', needKey, (req, res) => {
  const { userId, code, all } = req.body || {};
  let n = 0;
  for (const [k, c] of checks) {
    if (c.requester !== String(userId || '')) continue;
    if (all || k === String(code || '').toUpperCase()) { c.over = true; n++; }
  }
  if (!n) return res.status(404).json({ error: 'No active check found.' });
  res.json({ ok: true, count: n });
});
// the player's checker asks this every few seconds
app.get('/checker/poll', (req, res) => {
  const c = checks.get(String(req.query.code || '').toUpperCase());
  if (!c) return res.json({ over: false, missing: true });
  res.json({ over: !!c.over });
});
// Public link in the DM: the checker program is attached to the GitHub release as MMMAutoChecker.exe.
// The link opens a page that stays open and explains what is happening; the file itself comes from /checker/exe/file.
const chkPage = (body) => `<body style="font-family:sans-serif;background:#080c14;color:#fff;text-align:center;padding:80px 20px">${body}</body>`;
// The download link only works with a live check code: not after the check is over, not after the player has started the program (they already have it), and at most 3 times.
const chkDownloadOk = (code) => { const c = checks.get(String(code || '').toUpperCase()); return !!c && c.expires > Date.now() && !c.over && !c.joined && (c.downloads || 0) < 3 ? c : null; };
const chkGone = (res) => res.status(410).set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' }).type('html').send(chkPage('<h2>This download link is no longer valid</h2><p>Ask the MMM official for a new check.</p>'));
app.get('/checker/exe', (req, res) => chkGone(res)); // the old public link is gone for good
app.get('/checker/exe/:code', async (req, res) => {
  if (!chkDownloadOk(req.params.code)) return chkGone(res);
  res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.setHeader('Cache-Control', 'no-store');
  let found = false;
  try { found = (await latestRelease()).assets.some(a => /autochecker.*\.exe$/i.test(a.name)); } catch (e) { console.error('/checker/exe release lookup:', e.message); }
  console.log(`/checker/exe page opened (${req.method}) - file ${found ? 'found' : 'MISSING'} on the latest release`);
  if (!found) return res.status(404).send(chkPage('<h2>The MMM Auto Checker is not available yet</h2><p>The latest release has no MMMAutoChecker.exe. Tell the official who sent you this.</p>'));
  res.send(chkPage(`<h2>Your MMM Auto Checker download is starting…</h2>
<p>If nothing happens in a few seconds, <a style="color:#00b0fc" href="/checker/exe/${req.params.code}/file">click here to download it</a>.</p>
<p style="color:#9aa4b5;max-width:560px;margin:24px auto">Your browser or Windows may warn about this file because it is new and asks for administrator rights. In Chrome/Edge choose <b>Keep</b> (or the ⋯ menu → Keep), and if Windows SmartScreen appears choose <b>More info → Run anyway</b>.</p>
<script>setTimeout(function(){location.href='/checker/exe/${req.params.code}/file'},800)</script>`));
});
app.get('/checker/exe/:code/file', async (req, res) => {
  console.log(`/checker/exe file requested (${req.method})`);
  const chk = chkDownloadOk(req.params.code); if (!chk) return chkGone(res);
  try {
    const { assets } = await latestRelease();
    const asset = assets.find(a => /autochecker.*\.exe$/i.test(a.name));
    if (!asset) return res.status(404).send('The latest release has no MMMAutoChecker.exe attached.');
    if (req.method === 'HEAD') return res.status(200).end();
    chk.downloads = (chk.downloads || 0) + 1;
    // streamed straight through this server (no redirect to another site, which some browsers/networks block)
    const r = await fetch(asset.url, { headers: ghHeaders('application/octet-stream'), redirect: 'follow' });
    if (!r.ok) { console.error('/checker/exe: GitHub answered', r.status); return res.status(500).send(`Could not download (GitHub said ${r.status}). Tell the official.`); }
    res.setHeader('Content-Type', 'application/octet-stream'); res.setHeader('Content-Disposition', 'attachment; filename="MMMAutoChecker.exe"');
    res.setHeader('Content-Encoding', 'identity'); res.setHeader('Cache-Control', 'no-store');
    if (asset.size) res.setHeader('Content-Length', asset.size);
    Readable.fromWeb(r.body).on('error', e => { console.error('/checker/exe stream:', e.message); res.destroy(); }).pipe(res);
  } catch (e) { console.error('/checker/exe:', e.message); if (!res.headersSent) res.status(500).send('Download failed: ' + e.message); }
});

// ---------- casting mod: only MMM Officials can get it, and it is never a file you can copy ----------
// Attach MMMOfficialCastingMod.dll to the GitHub release. The app asks for it here; the bot checks the Discord role first.
async function requireOfficial(req, res) {
  const uid = String(req.query.userId || (req.body && req.body.userId) || '');
  const guild = await client.guilds.fetch(GUILD_ID);
  const member = uid ? await guild.members.fetch(uid).catch(() => null) : null;
  if (!member || !hasRole(member, [...CASTER, ...COMMENTATOR])) { res.status(403).json({ error: 'The casting mod is only for MMM Officials.' }); return null; }
  if (process.env.MOD_PUBLIC !== '1' && uid !== (process.env.APP_MESSAGE_OWNER_ID || '1101643714033623120')) { res.status(403).json({ error: 'The casting mod is Coming Soon.' }); return null; } // owner only until MOD_PUBLIC=1
  return member;
}
app.get('/mod/payload', needKey, async (req, res) => {
  try {
    if (!await requireOfficial(req, res)) return;
    const { assets } = await latestRelease();
    const asset = assets.find(a => /castingmod/i.test(a.name) && /\.dll$/i.test(a.name));
    if (!asset) return res.status(404).json({ error: 'The latest release has no MMMOfficialCastingMod.dll attached.' });
    const r = await fetch(asset.url, { headers: ghHeaders('application/octet-stream'), redirect: 'follow' });
    if (!r.ok) return res.status(500).json({ error: `Could not download the casting mod (${r.status}).` });
    res.setHeader('Content-Type', 'application/octet-stream');
    if (asset.size) res.setHeader('Content-Length', asset.size);
    Readable.fromWeb(r.body).pipe(res);
  } catch (e) { console.error(e); if (!res.headersSent) res.status(500).json({ error: e.message }); }
});

// The MMM preset: only the user IDs in PRESET_ADMIN_IDS (Banner) can save it; every official's mod loads it automatically.
const PRESET_FILE = process.env.PRESET_FILE || path.join(__dirname, 'preset.json');
let presetState = { version: '0', preset: null };
try { presetState = JSON.parse(fs.readFileSync(PRESET_FILE, 'utf8')); } catch {}
const presetAdmins = () => (process.env.PRESET_ADMIN_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
app.get('/preset/get', needKey, async (req, res) => {
  try {
    if (!await requireOfficial(req, res)) return;
    res.json({ version: presetState.version, preset: presetState.preset, canEdit: presetAdmins().includes(String(req.query.userId)) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not load the preset.' }); }
});
app.post('/preset/set', needKey, async (req, res) => {
  try {
    if (!presetAdmins().includes(String(req.body.userId))) return res.status(403).json({ error: 'Only Banner can save the MMM preset.' });
    const p = req.body.preset;
    if (!p || typeof p !== 'object' || JSON.stringify(p).length > 4000) return res.status(400).json({ error: 'That preset is not valid.' });
    presetState = { version: String(Date.now()), preset: p };
    try { fs.writeFileSync(PRESET_FILE, JSON.stringify(presetState)); } catch (e) { console.error('Could not save the preset file:', e.message); }
    res.json({ ok: true, version: presetState.version });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not save the preset.' }); }
});

client.once('ready', async () => {
  console.log(`Bot online as ${client.user.tag}`);
  console.log(`Google config: client id starts ${envClean('GOOGLE_CLIENT_ID').slice(0, 12)}... | secret length ${envClean('GOOGLE_CLIENT_SECRET').length} | refresh token length ${refreshTokenClean().length} (starts "${refreshTokenClean().slice(0, 4)}")`);
  try { await (await client.guilds.fetch(GUILD_ID)).commands.set([lineUpCommand.toJSON(), sendAppCommand.toJSON(), checkCommand.toJSON()]); console.log('Slash commands registered: /line-up, /send-app-message, /scores-check'); }
  catch (e) { console.error('Could not register /line-up:', e.message); }
  getTeams(true).catch((e) => console.error('Teams:', e.message)); setInterval(() => getTeams(true).catch(() => {}), 10 * 60 * 1000);
  const server = app.listen(PORT, () => console.log(`API on :${PORT}`));
  audio.attach(server, (req, u) => req.headers['x-api-key'] === BOT_API_KEY && u.searchParams.get('userId') === vcOwner);
});
client.login(DISCORD_TOKEN);
