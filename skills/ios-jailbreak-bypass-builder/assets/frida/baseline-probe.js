'use strict';

// Passive probe: this script logs candidate checks and never changes a return value.

function safeCString(value) {
  try {
    if (value.isNull()) {
      return null;
    }
    return value.readUtf8String();
  } catch (_) {
    return '<unreadable>';
  }
}

function backtrace(context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE)
      .slice(0, 12)
      .map(DebugSymbol.fromAddress)
      .join('\n    ');
  } catch (_) {
    return '<backtrace unavailable>';
  }
}

function findExport(name) {
  try {
    return Module.findExportByName(null, name);
  } catch (_) {
    return null;
  }
}

function observe(name, callbacks) {
  const address = findExport(name);
  if (address === null) {
    return;
  }
  Interceptor.attach(address, callbacks);
  console.log('[probe] observing ' + name + ' at ' + address);
}

['abort', 'exit', '_exit', '__assert_rtn'].forEach(function (name) {
  observe(name, {
    onEnter(args) {
      console.log('[termination] ' + name + '\n    ' + backtrace(this.context));
    }
  });
});

observe('ptrace', {
  onEnter(args) {
    console.log('[debugger] ptrace request=' + args[0].toInt32() +
      '\n    ' + backtrace(this.context));
  }
});

observe('sysctl', {
  onEnter() {
    console.log('[debugger] sysctl\n    ' + backtrace(this.context));
  }
});

observe('getenv', {
  onEnter(args) {
    this.key = safeCString(args[0]);
  },
  onLeave(retval) {
    if (this.key && (this.key.indexOf('DYLD_') === 0 ||
        this.key.toLowerCase().indexOf('frida') !== -1)) {
      console.log('[environment] getenv(' + this.key + ') -> ' + safeCString(retval));
    }
  }
});

['access', 'stat', 'lstat', 'open', 'fopen'].forEach(function (name) {
  observe(name, {
    onEnter(args) {
      this.path = safeCString(args[0]);
    },
    onLeave(retval) {
      const path = this.path || '';
      const lower = path.toLowerCase();
      if (lower.indexOf('/var/jb') !== -1 ||
          lower.indexOf('cydia') !== -1 ||
          lower.indexOf('sileo') !== -1 ||
          lower.indexOf('substrate') !== -1 ||
          lower.indexOf('ellekit') !== -1 ||
          lower.indexOf('frida') !== -1 ||
          lower.indexOf('sc_info') !== -1) {
        console.log('[filesystem] ' + name + '(' + path + ') -> ' + retval);
      }
    }
  });
});

['dlopen', 'dlopen_preflight'].forEach(function (name) {
  observe(name, {
    onEnter(args) {
      console.log('[image] ' + name + '(' + safeCString(args[0]) + ')');
    }
  });
});

Process.setExceptionHandler(function (details) {
  console.log('[exception] type=' + details.type + ' address=' + details.address +
    '\n    ' + backtrace(details.context));
  return false;
});

console.log('[probe] passive baseline loaded in PID ' + Process.id);
