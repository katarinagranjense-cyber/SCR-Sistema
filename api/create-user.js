const { createClient } = require('@supabase/supabase-js');

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Método não permitido.' });
    return;
  }

  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) {
    res.status(401).json({ error: 'Não autenticado.' });
    return;
  }

  const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);

  const { data: { user: caller }, error: callerErr } = await admin.auth.getUser(token);
  if (callerErr || !caller) {
    res.status(401).json({ error: 'Sessão inválida.' });
    return;
  }

  const { data: callerProfile, error: profileErr } = await admin
    .from('profiles').select('role').eq('id', caller.id).single();
  if (profileErr || !callerProfile || callerProfile.role !== 'admin') {
    res.status(403).json({ error: 'Apenas administradores podem criar usuários.' });
    return;
  }

  const { name, email, password, role } = req.body || {};
  if (!name || !email || !password || !role) {
    res.status(400).json({ error: 'Preencha todos os campos.' });
    return;
  }
  if (!['admin', 'staff', 'viewer'].includes(role)) {
    res.status(400).json({ error: 'Perfil inválido.' });
    return;
  }
  if (String(password).length < 6) {
    res.status(400).json({ error: 'Senha deve ter ao menos 6 caracteres.' });
    return;
  }

  const { data: created, error: createErr } = await admin.auth.admin.createUser({
    email, password, email_confirm: true, user_metadata: { name }
  });
  if (createErr) {
    const msg = /already registered|already exists/i.test(createErr.message) ? 'E-mail já cadastrado.' : createErr.message;
    res.status(400).json({ error: msg });
    return;
  }

  const { error: roleErr } = await admin
    .from('profiles').update({ role, name }).eq('id', created.user.id);
  if (roleErr) {
    res.status(500).json({ error: 'Usuário criado, mas falhou ao ajustar o perfil: ' + roleErr.message });
    return;
  }

  res.status(200).json({ ok: true, id: created.user.id });
};
