/* Небольшие прогрессивные улучшения: без внешних библиотек. */
(function () {
  "use strict";

  // Копирование одноразовой ссылки.
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var value = button.getAttribute("data-copy") || "";
      var original = button.textContent;
      var done = function () {
        button.textContent = "Скопировано";
        window.setTimeout(function () {
          button.textContent = original;
        }, 1800);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done, function () {
          button.textContent = "Не удалось";
        });
      } else {
        var field = document.createElement("textarea");
        field.value = value;
        field.setAttribute("readonly", "");
        field.className = "offscreen";
        document.body.appendChild(field);
        field.select();
        try {
          document.execCommand("copy");
          done();
        } catch (error) {
          button.textContent = "Не удалось";
        }
        document.body.removeChild(field);
      }
    });
  });

  // Обратный отсчёт до истечения одноразовой ссылки.
  document.querySelectorAll("[data-expires]").forEach(function (node) {
    var target = Date.parse(node.getAttribute("data-expires"));
    if (isNaN(target)) {
      return;
    }
    var render = function () {
      var left = Math.max(0, Math.floor((target - Date.now()) / 1000));
      var minutes = Math.floor(left / 60);
      var seconds = left % 60;
      node.textContent =
        String(minutes).padStart(2, "0") + ":" + String(seconds).padStart(2, "0");
      if (left === 0) {
        node.textContent = "истекла";
        document.querySelectorAll("[data-link-cta]").forEach(function (cta) {
          cta.setAttribute("aria-disabled", "true");
          cta.classList.add("is-disabled");
        });
        window.clearInterval(timer);
      }
    };
    render();
    var timer = window.setInterval(render, 1000);
  });

  // Защита от двойной отправки формы.
  document.querySelectorAll("form[data-submit-once]").forEach(function (form) {
    form.addEventListener("submit", function () {
      window.setTimeout(function () {
        form.querySelectorAll('button[type="submit"]').forEach(function (button) {
          button.disabled = true;
        });
      }, 0);
    });
  });

  // Подтверждение потенциально разрушительных действий.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });
})();
