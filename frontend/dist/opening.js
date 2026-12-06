    (() => {
      let seen = false;
      try { seen = sessionStorage.getItem('sentinel.intro.v2') === 'seen'; } catch {}
      try { document.documentElement.classList.toggle('motion-paused', localStorage.getItem('sentinel.motion') === 'paused'); } catch {}
      if (!seen && !document.documentElement.classList.contains('motion-paused') && !matchMedia('(prefers-reduced-motion: reduce)').matches && Element.prototype.animate) {
        document.documentElement.classList.add('opening');
        window.introWatchdog = setTimeout(() => {
          if (window.finishSentinelIntro) window.finishSentinelIntro();
          else document.documentElement.classList.remove('opening');
        }, 3900);
      }
    })();
