// Progressive enhancements for the storefront. Everything works without
// JavaScript; this file only adds motion and convenience. It is loaded as an
// external file because the Content Security Policy blocks inline scripts
// (SR-11), and it never builds HTML from strings (no XSS sinks).
(function () {
  'use strict';
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ---- Confirm dialogs for dangerous buttons (admin) -------------------------
  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-confirm]');
    if (button && !window.confirm(button.getAttribute('data-confirm'))) event.preventDefault();
  });

  // ---- Dark / light theme ------------------------------------------------------
  document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var dark = document.documentElement.classList.toggle('dark');
      try { localStorage.setItem('theme', dark ? 'dark' : 'light'); } catch (e) { /* ignore */ }
    });
  });

  // ---- Mobile category menu -----------------------------------------------------
  var menuBtn = document.querySelector('[data-toggle-menu]');
  var menu = document.querySelector('[data-menu]');
  if (menuBtn && menu) {
    menuBtn.addEventListener('click', function () {
      var open = menu.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', String(open));
    });
  }

  // ---- Header shadow + back-to-top button on scroll ------------------------------
  var header = document.querySelector('.site-header');
  var toTop = document.querySelector('[data-to-top]');
  function onScroll() {
    var y = window.scrollY;
    if (header) header.classList.toggle('scrolled', y > 10);
    if (toTop) toTop.classList.toggle('show', y > 600);
  }
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  // ---- Toast messages fade out ----------------------------------------------------
  document.querySelectorAll('[data-autohide]').forEach(function (el) {
    if (el.classList.contains('alert-error')) return; // errors stay until the user acts
    setTimeout(function () { el.classList.add('hide'); }, 5000);
  });

  // ---- Reveal-on-scroll animation -------------------------------------------------
  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && !reduceMotion) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add('visible'); io.unobserve(e.target); }
      });
    }, { rootMargin: '0px 0px -40px 0px' });
    reveals.forEach(function (el, i) { el.style.transitionDelay = (i % 4) * 70 + 'ms'; io.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add('visible'); });
  }

  // ---- Hero carousel ----------------------------------------------------------------
  document.querySelectorAll('[data-carousel]').forEach(function (carousel) {
    var slides = carousel.querySelectorAll('.slide');
    var dots = carousel.querySelectorAll('[data-dot]');
    var index = 0;
    var timer = null;
    function show(i) {
      index = (i + slides.length) % slides.length;
      slides.forEach(function (s, n) { s.classList.toggle('is-active', n === index); });
      dots.forEach(function (d, n) { d.classList.toggle('is-active', n === index); });
    }
    function start() { if (!reduceMotion) { stop(); timer = setInterval(function () { show(index + 1); }, 5500); } }
    function stop() { if (timer) clearInterval(timer); }
    carousel.querySelector('[data-prev]').addEventListener('click', function () { show(index - 1); start(); });
    carousel.querySelector('[data-next]').addEventListener('click', function () { show(index + 1); start(); });
    dots.forEach(function (d) { d.addEventListener('click', function () { show(Number(d.getAttribute('data-dot'))); start(); }); });
    carousel.addEventListener('mouseenter', stop);
    carousel.addEventListener('mouseleave', start);
    carousel.classList.add('ready');
    start();
  });

  // ---- Deals countdown (to midnight, local time) ----------------------------------------
  document.querySelectorAll('[data-countdown]').forEach(function (box) {
    var h = box.querySelector('[data-h]');
    var m = box.querySelector('[data-m]');
    var s = box.querySelector('[data-s]');
    function pad(n) { return (n < 10 ? '0' : '') + n; }
    function tick() {
      var now = new Date();
      var end = new Date(now); end.setHours(24, 0, 0, 0);
      var left = Math.max(0, Math.floor((end - now) / 1000));
      h.textContent = pad(Math.floor(left / 3600));
      m.textContent = pad(Math.floor((left % 3600) / 60));
      s.textContent = pad(left % 60);
      s.classList.remove('tick'); void s.offsetWidth; s.classList.add('tick');
    }
    tick();
    setInterval(tick, 1000);
  });

  // ---- Horizontal product scrollers: arrow buttons ----------------------------------------
  document.querySelectorAll('[data-scroller]').forEach(function (row) {
    var wrap = document.createElement('div');
    wrap.className = 'scroller-wrap';
    row.parentNode.insertBefore(wrap, row);
    wrap.appendChild(row);
    ['left', 'right'].forEach(function (dir) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'scroll-btn ' + dir;
      b.setAttribute('aria-label', dir === 'left' ? 'Scroll left' : 'Scroll right');
      b.textContent = dir === 'left' ? '‹' : '›';
      b.addEventListener('click', function () {
        row.scrollBy({ left: (dir === 'left' ? -1 : 1) * row.clientWidth * 0.8, behavior: reduceMotion ? 'auto' : 'smooth' });
      });
      wrap.appendChild(b);
    });
  });

  // ---- Product image zoom (follows the mouse) -------------------------------------------------
  document.querySelectorAll('[data-zoom]').forEach(function (frame) {
    var img = frame.querySelector('img');
    frame.addEventListener('mousemove', function (e) {
      var r = frame.getBoundingClientRect();
      img.style.transformOrigin = ((e.clientX - r.left) / r.width) * 100 + '% ' + ((e.clientY - r.top) / r.height) * 100 + '%';
      frame.classList.add('zooming');
    });
    frame.addEventListener('mouseleave', function () { frame.classList.remove('zooming'); });
  });

  // ---- Quantity stepper ----------------------------------------------------------------
  document.querySelectorAll('[data-stepper]').forEach(function (stepper) {
    var input = stepper.querySelector('input');
    stepper.querySelectorAll('[data-step]').forEach(function (b) {
      b.addEventListener('click', function () {
        var min = Number(input.min) || 1;
        var max = Number(input.max) || 20;
        var next = (Number(input.value) || min) + Number(b.getAttribute('data-step'));
        input.value = Math.min(max, Math.max(min, next));
      });
    });
  });

  // ---- Little "fly" animation on add-to-cart / wishlist buttons --------------------------------
  document.querySelectorAll('.quick-add, .add-to-cart, .wish-form').forEach(function (form) {
    form.addEventListener('submit', function () {
      var btn = form.querySelector('button[type="submit"]');
      if (btn) btn.classList.add('pressed');
    });
  });
})();
