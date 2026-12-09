'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';

// Validate actual IP literals, not just IP-looking characters. The Go backend
// uses netip.ParseAddr and ignores malformed DNS resolver tokens, so keep the
// LuCI form's accepted values in sync with that contract.
function isValidIPv4Address(value) {
    var parts = String(value).split('.');
    if (parts.length !== 4)
        return false;
    return parts.every(function(part) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(part))
            return false;
        var octet = Number(part);
        return octet >= 0 && octet <= 255;
    });
}

function isValidIPv6Address(value) {
    var address = String(value);
    // Scoped literals are not accepted here: the backend canonicalizes DNS
    // resolver keys without a zone identifier, so accepting one is misleading.
    if (!address || address.indexOf('%') !== -1 || address.indexOf(':') === -1)
        return false;

    // IPv4-embedded IPv6 literals occupy the final two 16-bit groups.
    if (address.indexOf('.') !== -1) {
        var lastColon = address.lastIndexOf(':');
        if (lastColon < 0 || !isValidIPv4Address(address.slice(lastColon + 1)))
            return false;
        address = address.slice(0, lastColon + 1) + '0:0';
    }

    var compression = address.indexOf('::');
    if (compression !== address.lastIndexOf('::'))
        return false;

    var groups;
    if (compression !== -1) {
        var left = address.slice(0, compression);
        var right = address.slice(compression + 2);
        groups = (left ? left.split(':') : []).concat(right ? right.split(':') : []);
        // :: must stand for at least one 16-bit group.
        if (groups.length >= 8)
            return false;
    }
    else {
        groups = address.split(':');
        if (groups.length !== 8)
            return false;
    }

    return groups.every(function(group) { return /^[0-9A-Fa-f]{1,4}$/.test(group); });
}

function isValidIPAddress(value) {
    var address = String(value == null ? '' : value).trim();
    return isValidIPv4Address(address) || isValidIPv6Address(address);
}

function isInternalFlashPath(path) {
    path = String(path == null ? '' : path).trim().replace(/\/+$/, '');
    return path === '/etc/trafficchart-data' || path.indexOf('/etc/trafficchart-data/') === 0;
}

function historyTierAllowed(path, tier, enabled) {
    return !(enabled && isInternalFlashPath(path) && tier !== '1d');
}

return view.extend({
    render: function() {
        var m, s, o;
        var domainUpdateNotice = null;
        var domainStatusTimer = null;
        var manualUpdateInProgress = false;
        var updateDomains = rpc.declare({ object: 'luci.trafficchart', method: 'update_domains', expect: { '': {} } });
        var getDomainStatus = rpc.declare({ object: 'luci.trafficchart', method: 'get_domain_status', expect: { '': {} } });
        var getDomainGroups = rpc.declare({ object: 'luci.trafficchart', method: 'get_domain_groups', expect: { '': {} } });

        // Load the groups from the currently installed v2fly database before building
        // the form, so the selector always reflects the real list on this router.
        // Older configs kept the storage paths in "option persist_dir" (all resolutions): turn them into rows
        function migrateLegacyPersist() {
            var old = uci.get('trafficchart', 'global', 'persist_dir');
            if (old) {
                String(old).trim().split(/\s+/).forEach(function(p) {
                    if (!p) return;
                    var sid = uci.add('trafficchart', 'persist_target');
                    var flash = isInternalFlashPath(p);
                    uci.set('trafficchart', sid, 'path', p);
                    uci.set('trafficchart', sid, 'tier_5m', flash ? '0' : '1');
                    uci.set('trafficchart', sid, 'tier_1h', flash ? '0' : '1');
                    uci.set('trafficchart', sid, 'tier_1d', '1');
                });
                uci.unset('trafficchart', 'global', 'persist_dir');
            }

            // Normalize already-saved LuCI rows too: the backend intentionally
            // accepts internal flash only for the daily tier. Missing tier flags
            // default to enabled in the backend, so write explicit zeroes here.
            (uci.sections('trafficchart', 'persist_target') || []).forEach(function(section) {
                var sid = section['.name'];
                var path = uci.get('trafficchart', sid, 'path');
                if (!sid || !isInternalFlashPath(path)) return;
                uci.set('trafficchart', sid, 'tier_5m', '0');
                uci.set('trafficchart', sid, 'tier_1h', '0');
            });

            // This option has no runtime implementation; remove the obsolete
            // persisted value when the user next saves this settings page.
            uci.unset('trafficchart', 'global', 'dpi_risks');
        }

        return uci.load('trafficchart').then(migrateLegacyPersist).catch(function() {}).then(function() {
            return getDomainGroups().catch(function() { return { groups: [], available: false }; });
        }).then(function(groupData) {
        m = new form.Map('trafficchart', _('Traffic Chart Settings'),
            _('Settings for the Traffic Chart Go backend. ' +
              'Saving restarts the aggregator (cumulative totals reset, the history survives).'));

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('General'));

        o = s.option(form.Flag, 'enabled', _('Enable'), _('Disable to stop the aggregator entirely.'));
        o.default = '1';
        o.rmempty = false;

        o = s.option(form.Flag, 'apps', _('Application names'), _('Resolve application names inside Traffic Chart using its native Go DPI engine, DNS/SNI observations and the local V2Fly domain database. No Netifyd process or socket is used. This feature also works when DNS domain-name recording below is disabled, as long as the relevant packet or TLS hostname is visible.'));
        o.default = '1';
        o.depends('enabled', '1');

        o = s.option(form.Flag, 'dpi_capture_all_ports', _('Inspect application traffic on all TCP/UDP ports'),
            _('Optional expanded DPI coverage. Enabling this sends every TCP/UDP packet to the Go DPI engine and can substantially increase CPU use on busy routers. Disabled by default: common service ports, DNS, TLS/SNI and the built-in candidate-port signatures remain inspected. Enable only when you need detection on random or non-standard ports and can accept the additional CPU load.'));
        o.default = '0';
        o.rmempty = false;
        o.depends('apps', '1');

        o = s.option(form.Flag, 'dns_names', _('DNS domain names'),
            _('Observe clear-text DNS on the configured LAN interfaces with native Go packet sockets. DNS recording supplies per-client domain mappings and V2Fly warning groups.') + ' ' +
            _('The shared capture also reads TLS SNI on common HTTPS ports when either application names or DNS names are enabled: 443, 8443, 9443, 4443, 7443, 2053, 2083, 2087, 2096 and mail/IRC/MQTT TLS ports 465, 587, 993, 995, 143, 6697 and 8883. DNS TTLs are honored; names matched to a live flow remain until it closes.') + ' ' +
            _('Application names can use SNI and the V2Fly database even when DNS recording is disabled. A shared CDN IP with multiple live names for one client needs exact SNI or another flow-specific DPI observation to disambiguate connections.') + ' ' +
            _('DoH/DoT payloads are not decoded. QUIC/HTTP3 application names are detected natively when an authenticated QUIC Initial is available; otherwise a DNS observation may be needed.'));
        o.default = '1';
        o.depends('enabled', '1');

        o = s.option(form.MultiValue, 'alert_groups', _('V2Fly warning groups'),
            _('Select one or more groups from the installed v2fly database. A red warning is shown when a domain belongs to any selected group. Select “No warning groups” to disable these warnings (it overrides any group selections). Update the service database below to refresh this list.'));
        o.rmempty = true;
        o.multiple = true;
        o.size = 8;
        o.default = ['category-porn'];
        var groupNames = groupData && Array.isArray(groupData.groups) ? groupData.groups : [];
        groupNames = groupNames.filter(function(group, index, all) { return all.indexOf(group) === index; }).sort();
        groupNames.forEach(function(group) {
            var label = group.replace(/^category-/, '').replace(/-/g, ' ');
            label = label.replace(/\b\w/g, function(c) { return c.toUpperCase(); });
            o.value(group, label);
        });
        if (!groupNames.length) {
            o.value('category-porn', _('Pornography — fallback; update database to load available groups'));
            o.description = _('The group list is not available yet. Run “Update now” below to download the v2fly database and populate this selector.');
        }
        o.value('none', _('No warning groups — disable group warnings'));

        o = s.option(form.Value, 'alert_keywords', _('Legacy warning keywords'),
            _('Optional application-name matches. Plain terms match anywhere (case-insensitive); use * for any text and ? for one character. Multiple terms can be separated by spaces or commas. V2Fly group warnings are configured above.'));
        o.placeholder = 'ads *ads ads* *ads*';
        o.default = '';
        o.rmempty = true;

        o = s.option(form.Flag, 'domain_auto_update', _('Automatic service-list update'),
            _('Download the current v2fly domain-list-community database and rebuild the local service lookup. The database is a RAM cache in /tmp/trafficchart-db and is downloaded again after every reboot. If periodic updates are disabled, a missing cache is still downloaded once at startup.'));
        o.default = '1';
        o.depends('enabled', '1');

        o = s.option(form.Value, 'domain_update_days', _('Service-list refresh interval (days)'),
            _('How often the automatic v2fly list refresh is allowed. A manual update is always possible. Default: 7 days.'));
        o.datatype = 'uinteger';
        o.validate = function(section_id, value) {
            if (value == null || value === '') return true;
            if (!/^[1-9][0-9]*$/.test(value))
                return _('Enter a whole number of days (at least 1).');
            return Number(value) <= 3650 ? true : _('Use a refresh interval between 1 and 3650 days.');
        };
        o.placeholder = '7';
        o.depends('domain_auto_update', '1');

        o = s.option(form.Button, 'domain_update', _('Service database'),
            _('Download and compile the current v2fly/domain-list-community release now into the RAM cache /tmp/trafficchart-db. The live DNS watcher continues using the previous list until the new file is complete.'));
        o.inputtitle = _('Update now');
        o.inputstyle = 'apply';
        o.onclick = function() {
            if (manualUpdateInProgress) {
                setDomainUpdateNotice(_('A service database update is already being monitored.'));
                return Promise.resolve();
            }
            manualUpdateInProgress = true;
            var statusEl = document.getElementById('trafficchart-domain-status');
            setDomainUpdateNotice(null);
            if (statusEl) {
                statusEl.innerHTML = '';
                statusEl.appendChild(E('div', { 'style': 'font-weight:bold;' }, _('Starting service database update…')));
            }
            // Establish a reliable baseline before launching the updater. Without it,
            // a fast completion after a transient status-RPC failure could be mistaken
            // for the old terminal status and the group selector would never refresh.
            function readBaseline(retries) {
                return getDomainStatus().catch(function(err) {
                    if (retries <= 0) throw err;
                    return new Promise(function(resolve) { setTimeout(resolve, 500); })
                        .then(function() { return readBaseline(retries - 1); });
                });
            }
            // A quick update can finish before the first 1-second poll observes RUNNING;
            // the saved baseline lets us recognize its new terminal status.
            return readBaseline(2).then(function(before) {
                var beforeSignature = [before.status, before.last_attempt, before.last_success, before.message, before.rules, before.changed].join('|');
                return updateDomains().then(function() {
                    var sawRunning = false;
                    var pollInFlight = false;
                    var statusReadError = false;
                    var startedAt = Date.now();
                    var warnedStart = false;
                    var warnedLong = false;
                    var timer = setInterval(function() {
                        if (!document.getElementById('trafficchart-domain-status')) {
                            clearInterval(timer);
                            manualUpdateInProgress = false;
                            return;
                        }
                        // Avoid overlapping RPC requests on a slow router. Otherwise responses
                        // may arrive out of order and a stale RUNNING/FAILED state can win.
                        if (pollInFlight) return;
                        pollInFlight = true;
                        var elapsed = Math.floor((Date.now() - startedAt) / 1000);
                        pollDomainStatus().then(function(st) {
                            if (statusReadError) {
                                statusReadError = false;
                                setDomainUpdateNotice(null);
                            }
                            if (st && st.status === 'RUNNING') sawRunning = true;
                            var signature = st ? [st.status, st.last_attempt, st.last_success, st.message, st.rules, st.changed].join('|') : null;
                            var changedFromBefore = beforeSignature !== null && signature !== beforeSignature;
                            var finished = st && st.status !== 'RUNNING' && (sawRunning || changedFromBefore);
                            if (finished) {
                                clearInterval(timer);
                                manualUpdateInProgress = false;
                                setDomainUpdateNotice(null);
                                if (st.status === 'OK') {
                                    refreshDomainGroupOptions().then(function(refreshed) {
                                        if (!refreshed) setDomainUpdateNotice(_('The update succeeded, but the group list could not be loaded. Reload this page to refresh the selector.'));
                                    });
                                }
                            } else {
                                if (elapsed >= 10 && !sawRunning && !warnedStart) {
                                    warnedStart = true;
                                    setDomainUpdateNotice(_('No new update state appeared yet. Status checks will continue; the updater may be starting or already running.'));
                                }
                                if (elapsed >= 120 && !warnedLong) {
                                    warnedLong = true;
                                    setDomainUpdateNotice(_('The update is taking longer than 120 seconds. Status checks will continue; the updater may still be running.'));
                                }
                                if (elapsed >= 1200) {
                                    clearInterval(timer);
                                    manualUpdateInProgress = false;
                                    setDomainUpdateNotice(_('No final update status was received after 20 minutes. The updater may still be running; reload this page to check its status.'));
                                }
                            }
                        }).catch(function(err) {
                            // A transient status RPC failure must not permanently stop the
                            // observer: the updater can still finish and publish a new group list.
                            statusReadError = true;
                            var detail = err && err.message ? err.message : err;
                            if (elapsed >= 1200) {
                                clearInterval(timer);
                                manualUpdateInProgress = false;
                                setDomainUpdateNotice(_('No final update status was received after 20 minutes. Last status error: ') + detail);
                            } else {
                                setDomainUpdateNotice(_('Could not read update status; retrying: ') + detail);
                            }
                        }).then(function() {
                            pollInFlight = false;
                        });
                    }, 1000);
                    // The 1-second timer owns status polling during the update. The normal
                    // 5-second status timer is suspended to avoid out-of-order DOM updates.
                    return true;
                });
            }).catch(function(err) {
                manualUpdateInProgress = false;
                var el = document.getElementById('trafficchart-domain-status');
                if (el) {
                    el.innerHTML = '';
                    el.appendChild(E('div', { 'style': 'font-weight:bold;' }, _('ERROR: ') + (err && err.message ? err.message : err)));
                }
            });
        };

        // The update status is shown inside the field of the update button (directly below it),
        // not as a separate option row.
        var renderUpdateButton = o.render;
        o.render = function() {
            return Promise.resolve(renderUpdateButton.apply(this, arguments)).then(function(node) {
                var field = node && node.querySelector ? node.querySelector('.cbi-value-field') : null;
                if (!field) return node;
                var status = E('div', { 'id': 'trafficchart-domain-status', 'style': 'margin-top:0.5em; padding:0.6em 0.8em; border:1px solid var(--border-color-medium); border-radius:4px; max-width:48em;' }, _('Loading…'));
                var desc = field.querySelector('.cbi-value-description');
                if (desc) field.insertBefore(status, desc); else field.appendChild(status);
                return node;
            });
        };

        function fmtTime(v) {
            return v || _('Never');
        }
        function refreshDomainGroupOptions() {
            return getDomainGroups().then(function(data) {
                var groups = data && Array.isArray(data.groups) ? data.groups : [];
                groups = groups.filter(function(group, index, all) { return all.indexOf(group) === index; }).sort();
                if (!groups.length) return false;
                var selects = document.querySelectorAll('select[name$=".alert_groups"]');
                for (var i = 0; i < selects.length; i++) {
                    var select = selects[i];
                    var selected = {};
                    for (var j = 0; j < select.options.length; j++)
                        if (select.options[j].selected) selected[select.options[j].value] = true;
                    while (select.options.length) select.remove(0);
                    groups.forEach(function(group) {
                        var label = group.replace(/^category-/, '').replace(/-/g, ' ')
                            .replace(/\b\w/g, function(c) { return c.toUpperCase(); });
                        var option = new Option(label, group);
                        option.selected = !!selected[group];
                        select.add(option);
                    });
                    // Keep the explicit opt-out available when the live group list is refreshed.
                    var disabledOption = new Option(_('No warning groups — disable group warnings'), 'none');
                    disabledOption.selected = !!selected.none;
                    select.add(disabledOption);
                    if (window.jQuery) window.jQuery(select).trigger('change');
                }
                var statusEl = document.getElementById('trafficchart-domain-status');
                if (statusEl) {
                    var note = E('div', { 'style': 'margin-top:0.35em;' }, _('Loaded ') + groups.length + _(' available V2Fly groups. The selector has been refreshed.'));
                    statusEl.appendChild(note);
                }
                return true;
            }).catch(function() { return false; });
        }

        function setDomainUpdateNotice(message) {
            domainUpdateNotice = message || null;
            var el = document.getElementById('trafficchart-domain-status');
            if (!el) return;
            var notes = el.querySelectorAll('.trafficchart-domain-update-notice');
            for (var i = 0; i < notes.length; i++) notes[i].remove();
            if (domainUpdateNotice) {
                el.appendChild(E('div', { 'class': 'trafficchart-domain-update-notice', 'style': 'margin-top:0.35em;' }, domainUpdateNotice));
            }
        }

        function pollDomainStatus() {
            return getDomainStatus().then(function(st) {
                var el = document.getElementById('trafficchart-domain-status');
                if (!el) return;
                var status = st && st.status ? st.status : 'NOT UPDATED';
                var ok = status === 'OK';
                var running = status === 'RUNNING';
                var cls = ok ? 'success' : (running ? 'warning' : 'danger');
                var changed = st && st.changed === 'yes' ? _('Yes') : _('No');
                var rules = Number(st && st.rules || 0);
                var previous = Number(st && st.previous_rules || 0);
                el.innerHTML = '';
                el.appendChild(E('div', { 'style': 'font-weight:bold; margin-bottom:0.35em;' }, [
                    E('span', { 'class': 'label ' + cls }, status),
                    ' ', st && st.message ? st.message : ''
                ]));
                el.appendChild(E('div', {}, _('Entries: ') + rules));
                el.appendChild(E('div', {}, _('Changed: ') + changed + (previous ? ' (' + previous + ' → ' + rules + ')' : '')));
                el.appendChild(E('div', {}, _('Last successful update: ') + fmtTime(st && st.last_success_text)));
                el.appendChild(E('div', {}, _('Last attempt: ') + fmtTime(st && st.last_attempt_text)));
                if (domainUpdateNotice) {
                    el.appendChild(E('div', { 'class': 'trafficchart-domain-update-notice', 'style': 'margin-top:0.35em;' }, domainUpdateNotice));
                }
                return st;
            }).catch(function(err) {
                var el = document.getElementById('trafficchart-domain-status');
                if (el && err) el.textContent = _('Could not read update status: ') + (err.message || err);
                throw err;
            });
        }

        o = s.option(form.Value, 'dns_iface', _('DNS / SNI capture interfaces'), _('A single interface (usually br-lan) limits capture to that interface. With multiple entries, the legacy capture mode uses the global any device and observes matching DNS/TLS packets on all interfaces; the list is used for availability checks and local-address lookup, not as a packet-level allow-list. This also controls the SNI capture used for native app names when DNS name recording is disabled. Add lo to include DNS/SNI lookups from services running on the router itself.'));
        o.placeholder = 'br-lan,br-guest';
        o.depends('dns_names', '1');
        o.depends('apps', '1');
        o.validate = function(section_id, value) {
            if (value === null) return true;
            // Match the Go parseCaptureInterfaces contract: only ordinary ASCII spaces
            // may surround names. String.trim() would accept tabs/newlines and
            // let the UI save a value the daemon rejects in its entirety.
            var normalized = value.replace(/^ +| +$/g, '');
            if (normalized === '') return true;
            if (value.length > 255) return _('Use a comma-separated list of interface names (maximum 255 characters).');
            var names = normalized.split(',');
            for (var i = 0; i < names.length; i++) {
                var name = names[i].replace(/^ +| +$/g, '');
                if (!name || name.length > 15 || !/^[A-Za-z0-9._-]+$/.test(name))
                    return _('Each interface must be 1–15 characters: A-Z, 0-9, dot, underscore or hyphen; separate interfaces with commas.');
            }
            return true;
        };

        o = s.option(form.Value, 'dns_keep_hours', _('Keep expired DNS answers (hours)'),
            _('DNS answers are kept this long after their TTL ran out and are used only when no current answer exists. ' +
              'Needed to name connections that live longer than the TTL (internet radio, IRC, push, QUIC) or that were already running when the service was restarted. 0 = off. Default: 48.'));
        o.placeholder = '48';
        o.validate = function(section_id, value) {
            if (value === null || value === '') return true;
            if (!/^[0-9]+$/.test(String(value)) || Number(value) > 720) return _('Enter a whole number of hours from 0 to 720.');
            return true;
        };
        o.depends('dns_names', '1');

        o = s.option(form.Flag, 'dns_auto_resolvers', _('Detect resolvers from DHCP'),
            _('Reads the DNS servers the router hands out to its clients (DHCP option 6, IPv6 RDNSS) and treats them as central resolvers: ' +
              'their lookups towards the internet are used for every client. Needed when the clients talk to the resolver inside the switch.'));
        o.default = '1';
        o.rmempty = false;
        o.depends('dns_names', '1');

        o = s.option(form.Flag, 'dns_any_client', _('Use names seen for other devices'),
            _('When nothing is known for a device itself, take the name the DNS capture saw for the same destination address - as long as exactly one name is known for it. ' +
              'Makes names appear when the devices talk to a central resolver (Pi-hole) inside the switch and only the resolver\'s own lookups are visible. A shared CDN address with several names is left unnamed.'));
        o.default = '1';
        o.rmempty = false;
        o.depends('dns_names', '1');

        o = s.option(form.Value, 'dns_resolvers', _('Additional DNS resolvers'),
            _('Resolvers that are not announced by DHCP (static client settings). Pi-hole / AdGuard resolvers handed out by DHCP option 6 or IPv6 RDNSS are found automatically. Space separated addresses; use this when clients talk to them inside the switch, ' +
              'so only the resolvers\' own lookups towards the internet reach the capture interface: those answers then count for every client.'));
        o.placeholder = '192.168.1.8 192.168.1.18';
        o.depends('dns_names', '1');
        o.validate = function(section_id, value) {
            if (value === null) return true;
            // Keep the accepted separators identical to dnsResolverTokens() in
            // Go. JavaScript \s also matches NBSP and other Unicode whitespace,
            // which the backend would retain inside a token and then discard.
            var tokens = value.split(/[ ,\t]+/).filter(Boolean);
            return tokens.every(function(token) {
                // The backend parses each token verbatim; isValidIPAddress trims
                // broader Unicode whitespace for other fields, so reject it here.
                return token === token.trim() && isValidIPAddress(token);
            }) ? true : _('Use an IPv4 or IPv6 address.');
        };

        o = s.option(form.Flag, 'rdns_names', _('Reverse DNS for unnamed destinations'),
            _('Last fallback: for remote addresses that native DPI, DNS and TLS SNI could not name, look up the PTR record (reverse DNS). ' +
              'Needs dig, drill or nslookup. Names are cached (24 h, failures 30 min) and replaced as soon as a better name is known. ' +
              'PTR names are often provider names (e.g. ec2-....amazonaws.com) and are shown as their registrable domain. ' +
              'Note: the looked-up addresses are sent to your resolver.'));
        o.default = '1';
        o.rmempty = false;
        o.depends('enabled', '1');

        o = s.option(form.Value, 'rdns_server', _('Reverse DNS resolver'),
            _('Optional IP address of the resolver used for PTR lookups. Empty = system resolver.'));
        o.placeholder = '127.0.0.1';
        o.depends('rdns_names', '1');
        o.validate = function(section_id, value) {
            if (value === null || value === '') return true;
            return value === value.trim() && isValidIPAddress(value)
                ? true : _('Use a valid IPv4 or IPv6 address.');
        };

        o = s.option(form.ListValue, 'backend', _('Shaper backend'),
            _('Auto selects NSS hardware offload if the nssifb device exists and the nss_ifb module is loaded, otherwise the generic reader.'));
        o.value('auto', _('Auto'));
        o.value('nss', _('NSS hardware offload'));
        o.value('generic', _('Generic (cake / htb+fq_codel / any other qdisc)'));
        o.default = 'auto';

        o = s.option(form.Value, 'interval', _('Poll interval'), _('Seconds between conntrack passes (default 4; stretches automatically under load).'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('poll interval')); };
        o.placeholder = '4';

        o = s.option(form.Value, 'wan_dev', _('WAN device'),
            _('Empty = auto-detect (shaped devices are found in the kernel: ingress redirect to an ifb, or NSS nsstbl; otherwise the default route device). ' +
              'Set device names (e.g. eth1 pppoe-wan) or logical interfaces (wan), space separated, to override.'));
        o.placeholder = 'pppoe-wan';
        o.validate = function(section_id, value) {
            if (value === null || /^[ \t\n]*$/.test(value)) return true;
            // Match shell default IFS: space, tab and newline only. Other
            // Unicode/ASCII whitespace remains inside a token and is invalid.
            return value.split(/[ \t\n]+/).filter(Boolean).every(function(w) {
                return /^[A-Za-z0-9._@-]+$/.test(w);
            }) ? true : _('Use device or logical interface names containing only A-Z, 0-9, dot, underscore, @ and hyphen.');
        };

        o = s.option(form.Value, 'rate_win', _('Rate averaging window'),
            _('Seconds over which the live rates are averaged (default 20, minimum 2 x poll interval). Shorter = the display follows load changes faster, but is more jittery. ' +
              'For the fastest display use poll interval 2 and a window of 4-6.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('rate averaging window')); };
        o.placeholder = '20';

        o = s.option(form.Flag, 'tooltips', _('Detailed tooltips'),
            _('Maintains the application x destination, destination x device and device x application tables that ' +
              'feed the "top destinations / devices / applications" tooltips of the live view. Costs CPU on every ' +
              'accounted flow delta. Disabling leaves the tooltips empty; totals and the History tab are not affected.'));
        o.default = '1';

        o = s.option(form.Flag, 'hist_detail', _('History tooltip details'),
            _('Stores, per history bucket, the top destinations of each application, the top applications of each device and the top devices of each destination, ' +
              'so the History tooltips show the same as the live ones. Makes the history files and their RAM mirror several times larger; ' +
              'disabling it (or disabling detailed tooltips) leaves the History tooltips with the plain list of the same dimension. Applies to new buckets only.'));
        o.default = '1';
        o.depends('tooltips', '1');

        o = s.option(form.Value, 'l2_overhead', _('Link header size'),
            _('Bytes per packet the shaper counts but conntrack does not (used for "Not attributed"). "auto" measures it; ' +
              'or a fixed number: 14 Ethernet, 18 +VLAN, 22 +PPPoE, 26 +PPPoE+VLAN, 0 = no correction.'));
        o.placeholder = 'auto';
        o.validate = function(section_id, value) {
            if (value === null || value === '') return true;
            return /^(auto|[0-9]{1,2})$/.test(value) ? true : _('"auto" or a number of bytes (0-99).');
        };

        o = s.option(form.Flag, 'attr_totals', _('Router proxy attribution'),
            _('Tries to attribute the router\'s own WAN traffic (e.g. a stream proxy) to the LAN device it served, ' +
              'instead of showing it generically as "Router".'));
        o.default = '1';

        o = s.option(form.Value, 'attr_ports', _('Router proxy port(s)'),
            _('Port(s) of a stream proxy running on the router itself, space separated. Traffic served to LAN devices ' +
              'through these ports is credited to the device instead of showing up as generic "Router" traffic. Leave empty to use every port except the infrastructure ports below.') + ' ' +
            _('This pairs traffic volume; it cannot recover per-device destinations or applications from a proxy\'s separate outbound flow without proxy metadata.'));
        o.placeholder = _('all except the infrastructure ports below');
        o.validate = function(section_id, value) { return validatePortList(section_id, value, _('router proxy ports')); };
        o.write = writePortList;
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_skip_ports', _('Router infrastructure ports'),
            _('Only used when the field above is empty: ports that never count as "router is serving this device" (SSH, DNS, DHCP, NTP, DoT, mDNS, LuCI ...).'));
        o.placeholder = '22 53 67 68 80 123 443 853 5353 5355';
        o.validate = function(section_id, value) { return validatePortList(section_id, value, _('router infrastructure ports')); };
        o.write = writePortList;
        o.depends('attr_totals', '1');

        o = s.option(form.Flag, 'attr_topapps', _('Keep application names after attribution'),
            _('When router proxy traffic is attributed to a LAN device, keep the real application label in tooltip breakdowns instead of grouping it as "Proxy-Stream (via Router)". This only affects tooltip detail, not the device/application totals.'));
        o.default = '0';
        o.rmempty = false;
        o.depends('attr_totals', '1');

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('Router proxy attribution – thresholds'),
            _('Fine-tuning for the attribution algorithm. The defaults work well for typical stream proxies. ' +
              'Only relevant when "Router proxy attribution" is enabled above.'));

        o = s.option(form.Value, 'attr_win', _('Attribution window'),
            _('Seconds: how long accumulated bytes stay in the pairing pool. Router WAN bytes that find no matching ' +
              'device pool within this window stay on the Router device. Default: 60 s.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('attribution window')); };
        o.placeholder = '60';
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_tol', _('Volume tolerance'),
            _('Maximum fractional volume difference between a router application and a device pool for a match (0 – 1). ' +
              'Lower = stricter matching. Default: 0.6 (60 %).'));
        o.validate = function(section_id, value) {
            if (value === null || value === '') return true;
            return value === value.trim() && /^(?:0(?:\.[0-9]+)?|1(?:\.0+)?)$/.test(value)
                ? true : _('A fraction between 0 and 1 (e.g. 0.6).');
        };
        o.placeholder = '0.6';
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_min', _('Minimum bytes for pairing'),
            _('Both the router application pool and the device pool must hold at least this many bytes before a pair ' +
              'is attempted. Prevents tiny background flows from being mis-attributed. Default: 262144 (256 KiB).'));
        o.datatype = 'uinteger';
        o.placeholder = '262144';
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_share', _('Minimum router application share'),
            _('A router application must account for at least this fraction of total router WAN volume to be a ' +
              'candidate for attribution (prevents background traffic from being mis-credited). Default: 0.25 (25 %).'));
        o.validate = function(section_id, value) {
            if (value === null || value === '') return true;
            return value === value.trim() && /^0\.[0-9]+$/.test(value) && Number(value) > 0
                ? true : _('A fraction greater than 0 and less than 1 (e.g. 0.25).');
        };
        o.placeholder = '0.25';
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_max_apps', _('Max candidate applications'),
            _('Maximum number of router applications considered for attribution per poll (largest first). ' +
              '0 = unlimited. Default: 64.'));
        o.datatype = 'uinteger';
        o.placeholder = '64';
        o.depends('attr_totals', '1');

        o = s.option(form.Value, 'attr_max_devices', _('Max candidate devices'),
            _('Maximum number of LAN devices considered for attribution per poll (largest pool first). ' +
              '0 = unlimited. Default: 64.'));
        o.datatype = 'uinteger';
        o.placeholder = '64';
        o.depends('attr_totals', '1');

        // One row per storage location: a path and a checkbox for each history resolution.
        var ts = m.section(form.TableSection, 'persist_target', _('History storage locations'),
            _('Where the history is saved and reloaded from after a reboot; no row = RAM only. Per location choose which resolutions are written: ' +
              '5 min (24 hours view), hourly (Week / Month) and daily (Year, plus the link header calibration). ' +
              'Paths: /mnt/..., /media/..., /tmp/mnt/... (SD card, USB, network share) or /etc/trafficchart-data (internal flash, created automatically). ' +
              'Flash tip: tick only "daily" there (about one write per day); 5 min / hourly are written once per write interval. ' +
              'All available locations are written (mirrors); a missing one is caught up when it is back. ' +
              'A location below a mount point (mounted or listed in fstab) is only used while that mount point is mounted. The router mounts nothing itself.'));
        ts.anonymous = true;
        ts.addremove = true;
        ts.sortable = false;
        ts.addbtntitle = _('Add location');
        var pathOption = ts.option(form.Value, 'path', _('Path'));
        o = pathOption;
        o.placeholder = '/mnt/sda1/trafficchart';
        o.rmempty = false;
        o.validate = function(section_id, value) {
            if (value === null || value === '') return _('Enter a path.');
            // The Go shell-compatible persistence parser splits only ASCII space,
            // tab and LF. String.trim() also removes NBSP and other Unicode
            // whitespace, which would make LuCI accept a token Go later drops.
            var shellTrimmed = value.replace(/^[ \t\n]+|[ \t\n]+$/g, '');
            if (value.trim() !== shellTrimmed) return _('Remove unsupported whitespace from the path.');
            if (/\s/.test(shellTrimmed)) return _('Enter one path per row.');
            // the same location in two rows would only produce duplicate-path warnings in the log
            var me = this, norm = function(p) { return String(p || '').trim().replace(/\/+/g, '/').replace(/\/$/, ''); };
            var dupRow = ts.cfgsections().some(function(sid) { return sid !== section_id && norm(me.formvalue(sid)) === norm(value); });
            if (dupRow) return _('This location is already listed in another row.');
            return validPaths(section_id, shellTrimmed);
        };
        [ [ 'tier_5m', _('5 min'), '5m' ], [ 'tier_1h', _('Hourly'), '1h' ], [ 'tier_1d', _('Daily'), '1d' ] ].forEach(function(t) {
            var f = ts.option(form.Flag, t[0], t[1]);
            f.default = '1';
            f.rmempty = false;
            f.editable = true;
            f.validate = function(section_id, value) {
                var path = pathOption.formvalue(section_id);
                if (!historyTierAllowed(path, t[2], value === '1'))
                    return _('Internal flash supports daily history only. Disable 5 min and Hourly for this location.');
                return true;
            };
        });

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('History and persistent storage'),
            _('The History tab keeps 5 minute buckets (24 hours), hourly buckets (week, month) and daily buckets (year). ' +
              'Without a storage path they live in RAM only and are lost on reboot.'));

        // Several backend settings are parsed as integers by tc_cfg() or the
        // init script. LuCI's generic min()/range() validators can accept decimal
        // strings, which then get silently replaced by backend defaults. Validate
        // the actual integer contract in the UI as well.
        function validateInteger(section_id, value, min, max, label) {
            if (value === null || value === '') return true;
            if (!/^[0-9]+$/.test(String(value)))
                return _('Enter a whole number for %s.').format(label);
            var n = Number(value);
            // Go's native int is 32-bit on supported ARMv7/MIPS OpenWrt targets.
            // Keep every UI-accepted integer inside that shared range, even when
            // the daemon is built for a 64-bit host.
            var nativeIntMax = 2147483647;
            var upper = max == null ? nativeIntMax : Math.min(max, nativeIntMax);
            // Keep the accepted value exact across JavaScript and shell/awk consumers.
            if (!isFinite(n) || n > 9007199254740991 || n < min || n > upper) {
                return _('Enter a whole number from %d to %d for %s.').format(min, upper, label);
            }
            return true;
        }

        // bulk_bytes is parsed by Go strconv.ParseUint(..., 64). LuCI's generic
        // uinteger datatype only checks that the value is a non-negative integer;
        // it does not enforce the uint64 ceiling. Compare decimal strings here so
        // the check remains exact beyond JavaScript's 2^53 integer precision.
        function validateUint64(section_id, value, label) {
            if (value === null || value === '') return true;
            var raw = String(value);
            if (!/^[0-9]+$/.test(raw))
                return _('Enter a whole number for %s.').format(label);
            raw = raw.replace(/^0+(?=\d)/, '');
            var upper = '18446744073709551615';
            if (raw.length > upper.length || (raw.length === upper.length && raw > upper))
                return _('Enter a whole number up to %s for %s.').format(upper, label);
            return true;
        }

        // Accept blanks, commas and semicolons as separators ("4022, 8080" is as good as "4022 8080").
        // The stored value is always normalised to blank separated numbers, which is what the
        // backend (tc_cfg "list" type) expects; anything else would silently fall back to the default.
        function splitPorts(value) {
            return String(value == null ? '' : value).split(/[\s,;]+/).filter(function(x) { return x !== ''; });
        }
        function normalizePortList(value) {
            return splitPorts(value).map(function(x) { return /^[0-9]+$/.test(x) ? String(Number(x)) : x; }).join(' ');
        }
        function validatePortList(section_id, value, label) {
            var items = splitPorts(value);
            if (!items.length) return true;
            for (var i = 0; i < items.length; i++) {
                if (!/^[0-9]+$/.test(items[i]))
                    return _('Use numeric ports separated by spaces or commas for %s.').format(label);
                var port = Number(items[i]);
                if (!isFinite(port) || port < 1 || port > 65535)
                    return _('Ports in %s must be between 1 and 65535.').format(label);
            }
            return true;
        }
        function writePortList(section_id, value) {
            return form.Value.prototype.write.call(this, section_id, normalizePortList(value));
        }

        function validateInterfaceList(section_id, value) {
            if (value === null || /^[ \t\n]*$/.test(value)) return true;
            // Match the shipped shell loop default IFS (space, tab, newline).
            // JavaScript \s also splits NBSP and carriage return, which the
            // backend keeps inside a token and then ignores as an invalid name.
            var items = value.split(/[ \t\n]+/).filter(Boolean);
            for (var i = 0; i < items.length; i++) {
                if (items[i].length > 15 || !/^[A-Za-z0-9._-]+$/.test(items[i]))
                    return _('Use space-separated interface names of at most 15 characters.');
            }
            return true;
        }

        function validPaths(section_id, value) {
            if (value === null || value === '') return true;
            var ok = value.trim().split(/\s+/).every(function(w) {
                if (!/^\/(mnt|media|tmp\/mnt)(\/[A-Za-z0-9._-]+)+$/.test(w) &&
                    !/^\/etc\/trafficchart-data(\/[A-Za-z0-9._-]+)*$/.test(w)) return false;
                return w.split('/').every(function(part) { return part !== '.' && part !== '..'; });
            });
            return ok ? true : _('Use /etc/trafficchart-data (internal flash) or directories below /mnt, /media or /tmp/mnt; paths are separated by spaces.');
        }

        o = s.option(form.Value, 'persist_sec', _('Write interval'),
            _('Seconds between two writes to the storage (minimum 60). A clean stop, restart or reboot always writes everything.'));
        o.value('300', _('5 minutes'));
        o.value('900', _('15 minutes'));
        o.value('3600', _('1 hour (default)'));
        o.value('21600', _('6 hours'));
        // The backend's tc_cfg PERSIST_SEC contract is integer-only. A generic
        // range() validator accepts decimal values on some LuCI versions, after
        // which the backend silently falls back to 3600. Use the same strict
        // integer validator as the other settings consumed as shell integers.
        o.validate = function(section_id, value) {
            return validateInteger(section_id, value, 60, 604800, _('write interval'));
        };
        o.placeholder = '3600';

        o = s.option(form.Value, 'persist_timeout', _('Access timeout'),
            _('Seconds an access to a target may take before it is given up (3-120). Use the "soft" mount option for network shares.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 3, 120, _('access timeout')); };
        o.placeholder = '10';

        o = s.option(form.Value, 'hist_sec', _('5-minute bucket length'),
            _('Seconds per bucket of the finest resolution (24 hours view). Default: 300.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('5-minute bucket length')); };
        o.placeholder = '300';

        o = s.option(form.Value, 'hist_keep', _('5-minute buckets kept'),
            _('Default: 288 × 300 s = 24 h.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('5-minute bucket count')); };
        o.placeholder = '288';

        o = s.option(form.Value, 'hist_hour_keep', _('Hourly buckets kept'),
            _('Week and month view. Default: 744 = 31 days.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('hourly bucket count')); };
        o.placeholder = '744';

        o = s.option(form.Value, 'hist_day_keep', _('Daily history calendar days kept'),
            _('Year view. Default: 400 calendar days. Partial-day intervals are retained at their real timestamps. To bound router storage, the runtime also caps the file at 9,999 closed buckets and 32 MiB (plus at most one current open snapshot in the response); unusually frequent restarts or very large history entries can reach those safety ceilings earlier.'));
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 1, null, _('daily history retention days')); };
        o.placeholder = '400';

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('SQM classifier (nss-trafficchart.qos)'),
            _('Options of the nss-trafficchart.qos nftables classifier (not used by the chart). DNS redirect and TTL rewrite are off by default. Restart SQM after changing them.'));

        o = s.option(form.Flag, 'dns_redirect', _('Redirect DNS to the router'),
            _('Redirects DNS (port 53, UDP and TCP) coming from every non-WAN interface to the router\'s own resolver. ' +
              'Also hits VPN interfaces and clients that use their own resolver - use the exclusion list below if that is not wanted.'));
        o.default = '0';
        o.rmempty = false;

        o = s.option(form.Value, 'dns_redirect_exclude', _('Interfaces excluded from the redirect'),
            _('Space separated device names (e.g. wg0 tun0) whose DNS is left alone.'));
        o.placeholder = 'wg0';
        o.validate = function(section_id, value) { return validateInterfaceList(section_id, value); };
        o.depends('dns_redirect', '1');

        o = s.option(form.Value, 'bulk_bytes', _('Bulk threshold (bytes)'),
            _('TCP/UDP flows already classified as WEB, P2P or best-effort are moved to BULK after this conntrack byte count. Default: 300 MiB.'));
        o.datatype = 'uinteger';
        o.validate = function(section_id, value) { return validateUint64(section_id, value, _('Bulk threshold')); };
        o.default = '314572800';
        o.rmempty = false;

        o = s.option(form.Flag, 'ttl_fix', _('Normalise TTL / hop limit'),
            _('Rewrites packets with TTL/hop limit 63 or 127 to 64.'));
        o.default = '0';
        o.rmempty = false;

        o = s.option(form.Flag, 'reset_ct_marks', _('Reset connection marks on SQM start'),
            _('Zeroes the whole conntrack mark when SQM starts. Turn it off if mwan3 (or anything else) keeps state in the higher mark bits.'));
        o.default = '1';
        o.rmempty = false;

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('Advanced'));

        o = s.option(form.Value, 'app_max', _('Max applications'),
            _('Applications kept individually; further ones are summed as "(other)". Default: 400.'));
        o.datatype = 'uinteger';
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 0, null, _('Max applications')); };
        o.placeholder = '400';

        o = s.option(form.Value, 'host_max', _('Max destinations'),
            _('Destinations kept individually; idle ones are folded into "(other)" first, then the least-recently updated entries if the table stays full. Minimum: 20. Default: 512.'));
        o.datatype = 'uinteger';
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 20, null, _('Max destinations')); };
        o.placeholder = '512';

        o = s.option(form.Value, 'row_keep', _('Rows listed individually'),
            _('Devices and destinations listed individually in the live data (the most active ones); the rest is summed as "(other)". ' +
              '0 = list everything. Default: 40.'));
        o.datatype = 'uinteger';
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 0, null, _('Rows listed individually')); };
        o.placeholder = '40';

        o = s.option(form.Flag, 'fastpath', _('Skip unchanged connections'),
            _('Remembers conntrack entries that did not move a byte since the last poll and accepts them again without decoding them. ' +
              'Reduces the CPU load of the aggregator on a normal network, where most connections are idle. ' +
              'Costs some RAM per remembered connection (at most 20000) and a little more CPU if every connection is busy. ' +
              'The results are identical either way; switch it off to compare or if RAM is tight.'));
        o.default = '1';
        o.rmempty = false;

        s = m.section(form.NamedSection, 'global', 'trafficchart', _('Memory guard'),
            _('Restarts a background process when its memory use keeps growing. ' +
              'The guard watches the trafficchartd processes (aggregator, DNS/TLS capture, application-name reader) and ends one of them gracefully when its memory ' +
              'grew by more than the limit below since it started; the init system then starts it again.'));

        o = s.option(form.Flag, 'mem_guard', _('Enable memory guard'),
            _('A restart of the native DNS/TLS/DPI capture loses no cumulative traffic; maps are reloaded and application labels are resolved again as flows are seen. A restart of the aggregator starts the cumulative totals again; the history is kept.'));
        o.default = '1';
        o.rmempty = false;

        o = s.option(form.Value, 'mem_limit_mb', _('Memory growth limit (MB)'),
            _('A process is restarted when it uses this many MB more than it did after its start-up. Applies to each process on its own. ' +
              'Default: 48. Lower = restarts more often, higher = more memory may be used before the restart.'));
        o.placeholder = '48';
        o.validate = function(section_id, value) { return validateInteger(section_id, value, 8, 4096, _('memory growth limit')); };
        o.depends('mem_guard', '1');

        var rendered = m.render();
        rendered.then(function(node) {
            // pollDomainStatus already displays RPC errors in the status field;
            // consume its rejection here to avoid an unhandled Promise rejection.
            pollDomainStatus().catch(function() {});
            domainStatusTimer = window.setInterval(function() {
                // LuCI removes the previous view on navigation. Stop polling once
                // its status element is gone instead of leaving a permanent timer.
                if (!document.getElementById('trafficchart-domain-status')) {
                    window.clearInterval(domainStatusTimer);
                    domainStatusTimer = null;
                    manualUpdateInProgress = false;
                    return;
                }
                // The error is rendered by pollDomainStatus itself. Do not leave
                // rejected status requests unhandled on this recurring timer.
                if (!manualUpdateInProgress) pollDomainStatus().catch(function() {});
            }, 5000);
        });
        return rendered;
        });
    }
});
