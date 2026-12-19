/* Hellagape Admin — charts + small page behaviours (copy buttons,
   click-to-select, destructive confirms). Data arrives as a JSON block so
   the page stays inside a strict `script-src 'self'` CSP (no inline JS).
   Chart code is guarded, never an early return: pages without charts
   (Settings) still need the copy/confirm handlers below. */
(function () {
  'use strict';

  var node = document.getElementById('hg-chart-data');
  var payload = {};
  if (node) {
    try {
      payload = JSON.parse(node.textContent || '{}');
    } catch (err) {
      payload = {};
    }
  }

  var PALETTE = [
    '#1d4f9e', '#7aa2e3', '#067647', '#f79009', '#b42318',
    '#6941c6', '#0e9384', '#c11574', '#475467', '#12b76a'
  ];

  if (typeof Chart !== 'undefined') {
  Chart.defaults.font.family =
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.color = '#667085';
  Chart.defaults.animation.duration = 450;

  function money(cents) {
    return '$' + (cents / 100).toFixed(2);
  }

  function build(key, spec) {
    var canvas = document.getElementById('chart-' + key);
    if (!canvas) return;

    var type = spec.type || 'line';
    var datasets = (spec.datasets || []).map(function (set, i) {
      var colour = set.color || PALETTE[i % PALETTE.length];
      var base = {
        label: set.label || '',
        data: set.data || [],
        borderColor: colour,
        backgroundColor: colour,
        borderWidth: type === 'line' ? 2 : 0,
        tension: 0.32,
        pointRadius: 0,
        pointHoverRadius: 4,
        pointHoverBackgroundColor: colour,
        pointHoverBorderColor: '#fff',
        pointHoverBorderWidth: 2,
        fill: type === 'line' && set.fill !== false
      };
      if (type === 'line') {
        base.backgroundColor = hexA(colour, 0.10);
      }
      if (type === 'bar') {
        base.borderRadius = 3;
        base.maxBarThickness = 26;
      }
      if (type === 'doughnut') {
        base.backgroundColor = (set.data || []).map(function (_, j) {
          return PALETTE[j % PALETTE.length];
        });
        base.borderColor = '#fff';
        base.borderWidth = 2;
      }
      return base;
    });

    var scales = {};
    if (type !== 'doughnut' && type !== 'pie') {
      scales.x = {
        grid: { display: false },
        border: { color: '#e4e7ec' },
        ticks: { maxRotation: 0, autoSkipPadding: 14, maxTicksLimit: 8 }
      };
      scales.y = {
        beginAtZero: true,
        grid: { color: '#f2f4f7', drawTicks: false },
        border: { display: false },
        ticks: {
          precision: 0,
          padding: 8,
          callback: spec.money ? function (v) { return money(v); } : undefined
        }
      };
    }

    new Chart(canvas.getContext('2d'), {
      type: type,
      data: { labels: spec.labels || [], datasets: datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: {
            display: datasets.length > 1 || type === 'doughnut',
            position: type === 'doughnut' ? 'right' : 'top',
            align: 'end',
            labels: { boxWidth: 8, boxHeight: 8, usePointStyle: true, pointStyle: 'circle', padding: 14 }
          },
          tooltip: {
            backgroundColor: '#101828',
            padding: 10,
            cornerRadius: 8,
            displayColors: datasets.length > 1,
            boxWidth: 8,
            boxHeight: 8,
            usePointStyle: true,
            callbacks: spec.money
              ? { label: function (c) { return ' ' + c.dataset.label + ': ' + money(c.parsed.y); } }
              : {}
          }
        },
        scales: scales
      }
    });
  }

  function hexA(hex, alpha) {
    var h = hex.replace('#', '');
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    var n = parseInt(h, 16);
    return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
  }

  Object.keys(payload).forEach(function (key) {
    build(key, payload[key]);
  });
  }

  // Inline event handlers are blocked by the admin CSP (`script-src 'self'`),
  // so destructive confirmations and click-to-select live here.
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    // data-confirm may sit on the form or on the clicked submit button
    // (Settings has rotate + revoke in one form, different messages).
    var submitter = event.submitter;
    var message = (submitter && submitter.getAttribute('data-confirm')) ||
      form.getAttribute('data-confirm');
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  });

  document.querySelectorAll('[data-select]').forEach(function (input) {
    input.addEventListener('focus', function () { input.select(); });
    input.addEventListener('click', function () { input.select(); });
  });

  // Copy buttons (Settings → MCP endpoint/token/config snippet). Uses the
  // async clipboard where available, falls back to select + execCommand,
  // and always leaves the text selected so a manual copy still works.
  document.querySelectorAll('[data-copy-target]').forEach(function (button) {
    button.addEventListener('click', function () {
      var target = document.getElementById(button.getAttribute('data-copy-target'));
      if (!target) return;
      var status = button.parentElement &&
        button.parentElement.querySelector('[data-copy-status]');
      var original = button.textContent;
      function done(ok) {
        button.textContent = ok ? 'Copied \u2713' : 'Selected — copy manually';
        if (status) status.textContent = ok ? 'Copied to clipboard.' : 'Text selected; press Ctrl/Cmd+C.';
        window.setTimeout(function () {
          button.textContent = original;
          if (status) status.textContent = '';
        }, 2500);
      }
      function fallback() {
        target.focus();
        target.select();
        var ok = false;
        try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
        done(ok);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(target.value).then(function () {
          target.select();
          done(true);
        }, fallback);
      } else {
        fallback();
      }
    });
  });
})();
