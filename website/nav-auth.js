(function () {
  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  async function hydrateNavAuth() {
    var slot = document.getElementById('rb-nav-auth');
    if (!slot) return;
    try {
      var res = await fetch('/v1/me?next=' + encodeURIComponent(location.href));
      if (!res.ok) return;
      var data = await res.json();
      if (data.authenticated && data.user) {
        var u = data.user;
        var av = u.avatar
          ? '<img src="https://cdn.discordapp.com/avatars/' + encodeURIComponent(u.id) + '/' + encodeURIComponent(u.avatar) + '.png?size=64" alt="" style="width:20px;height:20px;border-radius:50%;object-fit:cover;vertical-align:middle;margin-right:6px;" />'
          : '';
        slot.outerHTML = '<a id="rb-nav-auth" href="/app#cards" class="nav-portal" title="Signed in with Discord across *.rbsoft.dev" style="display:inline-flex;align-items:center;">' + av + '@' + esc(u.username) + '</a>';
      } else if (data.login_url) {
        slot.setAttribute('href', data.login_url);
      }
    } catch (e) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', hydrateNavAuth);
  } else {
    hydrateNavAuth();
  }
})();
