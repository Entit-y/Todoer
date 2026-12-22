(function () {
  if (document.querySelector('.sidebar') === null) return;

  var bar = document.createElement('header');
  bar.className = 'mobile-bar';
  bar.innerHTML =
    '<a class="mobile-brand" href="/home" aria-label="Todoer home">' +
      '<img src="/assets/logo.svg" alt="">' +
      '<span>Todoer</span>' +
    '</a>' +
    '<button type="button" class="mobile-menu-btn" aria-label="Open navigation" aria-expanded="false">' +
      '<svg width="18" height="14" viewBox="0 0 18 14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">' +
        '<line x1="1" y1="1.5" x2="17" y2="1.5"/><line x1="1" y1="7" x2="17" y2="7"/><line x1="1" y1="12.5" x2="17" y2="12.5"/>' +
      '</svg>' +
    '</button>';

  var backdrop = document.createElement('div');
  backdrop.className = 'nav-backdrop';

  document.body.insertBefore(bar, document.body.firstChild);
  document.body.appendChild(backdrop);

  var btn = bar.querySelector('.mobile-menu-btn');

  function setOpen(open) {
    document.body.classList.toggle('nav-open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
    backdrop.classList.toggle('open', open);
  }

  btn.addEventListener('click', function () {
    setOpen(!document.body.classList.contains('nav-open'));
  });

  backdrop.addEventListener('click', function () { setOpen(false); });

  document.querySelectorAll('.sidebar a').forEach(function (link) {
    link.addEventListener('click', function () { setOpen(false); });
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') setOpen(false);
  });

  window.addEventListener('resize', function () {
    if (window.innerWidth > 900) setOpen(false);
  });
})();
