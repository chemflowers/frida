/**
 * Frida Call Graph Agent
 *
 * Hooks Java methods of a target package and tracks caller→callee
 * relationships using per-thread call stacks.
 * Events are sent to the Python side via send().
 */

let TARGET_PACKAGE = 'com.example.frida';
let TRACE_CONSTRUCTORS = false;
let MAX_DEPTH = 50;
let SEND_INTERVAL_MS = 300;

// ── per-thread call stack ────────────────────────────────────────────────
const threadStacks = {};

function getStack() {
    const tid = Process.getCurrentThreadId();
    if (!threadStacks[tid]) threadStacks[tid] = [];
    return threadStacks[tid];
}

// ── batched outgoing messages ────────────────────────────────────────────
const pendingCalls = {};   // "caller→callee" → count
let sendTimer = null;
let totalEvents = 0;

function flush() {
    const keys = Object.keys(pendingCalls);
    if (keys.length === 0) return;

    const batch = keys.map(k => {
        const count = pendingCalls[k];
        const idx = k.indexOf('\x00');
        return {
            caller: k.substring(0, idx),
            callee: k.substring(idx + 1),
            count: count
        };
    });
    totalEvents += batch.length;

    // Clear before send to avoid losing concurrent calls
    for (const k of keys) delete pendingCalls[k];

    send({ type: 'calls', batch: batch, totalEvents: totalEvents });
}

function recordCall(caller, callee) {
    const key = caller + '\x00' + callee;
    pendingCalls[key] = (pendingCalls[key] || 0) + 1;

    if (!sendTimer) {
        sendTimer = setTimeout(() => {
            sendTimer = null;
            flush();
        }, SEND_INTERVAL_MS);
    }
}

// ── build the hook implementation ────────────────────────────────────────
function makeHook(fullName, originalFn) {
    return function () {
        const stack = getStack();
        const caller = stack.length > 0
            ? stack[stack.length - 1]
            : '<root>';

        if (stack.length >= MAX_DEPTH) {
            return originalFn.apply(this, arguments);
        }

        recordCall(caller, fullName);

        stack.push(fullName);
        try {
            return originalFn.apply(this, arguments);
        } finally {
            stack.pop();
        }
    };
}

// ── hook every overload of a method ──────────────────────────────────────
function hookMethod(holder, methodName, className) {
    const fullName = className + '.' + methodName;
    try {
        const method = holder[methodName];
        if (!method || typeof method !== 'object') return;

        if (method.overloads && method.overloads.length > 0) {
            method.overloads.forEach(overload => {
                try {
                    overload.implementation = makeHook(fullName, overload);
                } catch (e) { /* skip */ }
            });
        } else if (typeof method.implementation !== 'undefined') {
            // No overloads — single implementation
            try {
                method.implementation = makeHook(fullName, method);
            } catch (e) { /* skip */ }
        }
    } catch (e) { /* skip */ }
}

// ── hook constructors ────────────────────────────────────────────────────
function hookConstructors(clazz, className) {
    if (!TRACE_CONSTRUCTORS) return;
    const fullName = className + '.<init>';
    try {
        const ctorHolder = clazz.$init;
        if (ctorHolder && ctorHolder.overloads) {
            ctorHolder.overloads.forEach(overload => {
                try {
                    overload.implementation = makeHook(fullName, overload);
                } catch (e) { /* skip */ }
            });
        }
    } catch (e) { /* skip */ }
}

// ── hook all methods of a class ──────────────────────────────────────────
const hookedClasses = new Set();
let hookedCount = 0;

function hookClass(className) {
    // Skip if already hooked
    if (hookedClasses.has(className)) return;

    try {
        const clazz = Java.use(className);
        const methods = clazz.class.getDeclaredMethods();

        methods.forEach(m => {
            const name = m.getName();
            // Skip internal / generated methods
            if (name.startsWith('access$')) return;
            hookMethod(clazz, name, className);
        });

        hookConstructors(clazz, className);
        hookedClasses.add(className);
        hookedCount++;
    } catch (e) {
        // Class not usable — skip silently
    }
}

// ── enumerate already-loaded classes ─────────────────────────────────────
function enumerateAndHook() {
    Java.perform(() => {
        Java.enumerateLoadedClasses({
            onMatch: className => {
                if (TARGET_PACKAGE && className.startsWith(TARGET_PACKAGE)) {
                    hookClass(className);
                }
            },
            onComplete: () => {
                send({
                    type: 'ready',
                    package: TARGET_PACKAGE,
                    classesHooked: hookedCount
                });
            }
        });
    });
}

// ── watch for classes loaded later ───────────────────────────────────────
let classLoadWatchInstalled = false;

function watchClassLoad() {
    if (classLoadWatchInstalled) return;

    Java.perform(() => {
        try {
            const ClassLoader = Java.use('java.lang.ClassLoader');
            const loadClass = ClassLoader.loadClass;
            if (!loadClass || !loadClass.overloads) return;

            loadClass.overloads.forEach(overload => {
                if (overload.argumentTypes.length === 1) {
                    overload.implementation = function (name) {
                        const result = overload.apply(this, arguments);
                        try {
                            const nameStr = String(name);
                            if (nameStr && nameStr.startsWith(TARGET_PACKAGE)) {
                                setTimeout(() => {
                                    Java.perform(() => hookClass(nameStr));
                                }, 0);
                            }
                        } catch (e) { /* skip */ }
                        return result;
                    };
                }
            });
            classLoadWatchInstalled = true;
        } catch (e) {
            // ClassLoader not available — may not be an Android/Java target
        }
    });
}

// ── start-up ─────────────────────────────────────────────────────────────
// Listen for configuration from Python
recv('config', function (cfg) {
    if (cfg.targetPackage !== undefined) TARGET_PACKAGE = cfg.targetPackage;
    if (cfg.traceConstructors !== undefined) TRACE_CONSTRUCTORS = cfg.traceConstructors;
    if (cfg.maxDepth !== undefined) MAX_DEPTH = cfg.maxDepth;
    if (cfg.sendIntervalMs !== undefined) SEND_INTERVAL_MS = cfg.sendIntervalMs;

    Java.perform(() => {
        watchClassLoad();
        enumerateAndHook();
    });
});

// If Java VM is already up (spawn mode), auto-start after a short delay
setTimeout(() => {
    Java.perform(() => {
        watchClassLoad();
        enumerateAndHook();
    });
}, 500);

send({ type: 'loaded' });
