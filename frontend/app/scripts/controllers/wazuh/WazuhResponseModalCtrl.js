(function () {
    'use strict';

    angular.module('theHiveControllers').controller('WazuhResponseModalCtrl',
        function ($uibModalInstance, $q, WazuhSrv, NotificationSrv, options) {
            var self = this;

            var parameterLabels = {
                srcip: 'IP address to block',
                dstip: 'IP address',
                dstuser: 'User account',
                srcuser: 'User account'
            };

            this.options = options;
            this.step = 'form';
            this.loading = true;
            this.running = false;
            this.servers = [];
            this.commands = [];
            this.agents = [];
            this.selected = {};
            this.context = null;
            this.result = null;
            this.state = {
                server: options.server || null,
                command: null,
                value: options.value || '',
                comment: '',
                allAgents: false,
                search: '',
                status: ''
            };

            this.parameterLabel = function () {
                var command = self.state.command;
                if (!command || !command.parameter) {
                    return null;
                }
                return parameterLabels[command.parameter] || command.parameter;
            };

            this.suggestions = function () {
                var command = self.state.command;
                if (!command || !command.parameter || !self.context) {
                    return [];
                }
                if (/ip$/.test(command.parameter)) {
                    return _.uniq((self.context.sourceIps || []).concat(self.context.ips || []));
                }
                if (/user$/.test(command.parameter)) {
                    return self.context.users || [];
                }
                return [];
            };

            this.platformFamily = function (agent) {
                var platform = ((agent.os || {}).platform || '').toLowerCase();
                if (platform === 'windows' || platform === 'darwin') {
                    return platform;
                }
                return platform ? 'linux' : 'unknown';
            };

            this.isCompatible = function (agent) {
                var command = self.state.command;
                if (!command || !command.platforms || command.platforms.length === 0) {
                    return true;
                }
                var family = self.platformFamily(agent);
                return family === 'unknown' || command.platforms.indexOf(family) !== -1;
            };

            this.selectedAgents = function () {
                return _.filter(_.values(self.selected), function (a) {
                    return !!a;
                });
            };

            this.toggleAgent = function (agent) {
                if (self.selected[agent.id]) {
                    delete self.selected[agent.id];
                } else {
                    self.selected[agent.id] = agent;
                }
            };

            this.loadAgents = function () {
                if (!self.state.server) {
                    self.agents = [];
                    return $q.resolve();
                }
                self.loadingAgents = true;
                return WazuhSrv.agents(self.state.server, self.state.search, self.state.status)
                    .then(function (agents) {
                        self.agents = agents;
                        // Keep the names of preselected agents up to date
                        _.each(agents, function (agent) {
                            if (self.selected[agent.id]) {
                                self.selected[agent.id] = agent;
                            }
                        });
                    })
                    .catch(function (err) {
                        self.agents = [];
                        NotificationSrv.error('Wazuh agents', err.data, err.status);
                    })
                    .finally(function () {
                        self.loadingAgents = false;
                    });
            };

            this.onServerChange = function () {
                self.selected = {};
                self.loadAgents();
            };

            this.onCommandChange = function () {
                var suggestions = self.suggestions();
                if (suggestions.length > 0 && suggestions.indexOf(self.state.value) === -1) {
                    self.state.value = suggestions[0];
                }
            };

            this.validationError = function () {
                if (!self.state.server) {
                    return 'Select a Wazuh server';
                }
                if (!self.state.command) {
                    return 'Select a command';
                }
                if (self.state.command.parameter && !self.state.value) {
                    return 'Give the ' + self.parameterLabel().toLowerCase();
                }
                if (!self.state.allAgents && self.selectedAgents().length === 0) {
                    return 'Select at least one agent';
                }
                return null;
            };

            this.review = function () {
                if (!self.validationError()) {
                    self.step = 'confirm';
                }
            };

            this.back = function () {
                self.step = 'form';
            };

            this.run = function () {
                self.running = true;
                var request = {
                    server: self.state.server,
                    command: self.state.command.name,
                    agents: self.state.allAgents ? [] : _.pluck(self.selectedAgents(), 'id'),
                    allAgents: self.state.allAgents,
                    value: self.state.command.parameter ? self.state.value : undefined,
                    comment: self.state.comment || undefined,
                    contextType: self.context ? self.options.contextType : undefined,
                    contextId: self.context ? self.options.contextId : undefined
                };
                WazuhSrv.run(request)
                    .then(function (action) {
                        self.result = action;
                        self.step = 'result';
                        if (action.status === 'Success') {
                            NotificationSrv.log('Active response ' + action.commandName + ' sent to Wazuh', 'success');
                        } else if (action.status === 'PendingApproval') {
                            NotificationSrv.log('Active response ' + action.commandName + ' is waiting for a second analyst', 'info');
                        } else {
                            NotificationSrv.log('Active response ' + action.commandName + ': ' + action.status, 'warning');
                        }
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh active response', err.data, err.status);
                    })
                    .finally(function () {
                        self.running = false;
                    });
            };

            this.close = function () {
                if (self.result) {
                    $uibModalInstance.close(self.result);
                } else {
                    $uibModalInstance.dismiss('cancel');
                }
            };

            function init() {
                var contextPromise = options.contextType && options.contextId ?
                    WazuhSrv.context(options.contextType, options.contextId).catch(function (err) {
                        NotificationSrv.error('Wazuh response context', err.data, err.status);
                        return null;
                    }) : $q.resolve(null);

                $q.all([WazuhSrv.servers(), WazuhSrv.commands(), contextPromise])
                    .then(function (responses) {
                        self.servers = responses[0];
                        self.commands = responses[1].commands;
                        self.context = responses[2];

                        var preferred = (self.context && self.context.servers) || [];
                        var names = _.pluck(self.servers, 'name');
                        if (!self.state.server || names.indexOf(self.state.server) === -1) {
                            self.state.server = _.find(preferred, function (s) {
                                return names.indexOf(s) !== -1;
                            }) || (names.length === 1 ? names[0] : null);
                        }

                        _.each((options.agents || []).concat((self.context && self.context.agents) || []), function (agent) {
                            self.selected[agent.id] = agent;
                        });

                        if (self.commands.length > 0) {
                            var wanted = self.context && (self.context.sourceIps || []).length > 0 ? 'srcip' : null;
                            self.state.command = _.find(self.commands, function (c) {
                                return c.parameter === wanted;
                            }) || self.commands[0];
                            self.onCommandChange();
                        }
                        return self.loadAgents();
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh', err.data, err.status);
                    })
                    .finally(function () {
                        self.loading = false;
                    });
            }

            init();
        });
})();
