(function () {
    'use strict';

    angular.module('theHiveControllers').controller('WazuhCtrl',
        function ($scope, $q, WazuhSrv, NotificationSrv, AuthenticationSrv) {
            var self = this;

            // TH4-016: agents, the command catalog and approvals need the manageAction permission
            this.canRespond = AuthenticationSrv.hasPermission('manageAction');
            this.pending = [];

            this.loading = true;
            this.servers = [];
            this.agents = [];
            this.history = [];
            this.filter = {
                server: null,
                search: '',
                status: ''
            };

            this.counts = function () {
                return _.countBy(self.agents, 'status');
            };

            this.loadAgents = function () {
                if (!self.filter.server || !self.canRespond) {
                    self.agents = [];
                    return $q.resolve();
                }
                self.loadingAgents = true;
                return WazuhSrv.agents(self.filter.server, self.filter.search, self.filter.status)
                    .then(function (agents) {
                        self.agents = agents;
                    })
                    .catch(function (err) {
                        self.agents = [];
                        NotificationSrv.error('Wazuh agents', err.data, err.status);
                    })
                    .finally(function () {
                        self.loadingAgents = false;
                    });
            };

            this.loadHistory = function () {
                return WazuhSrv.history(null, 200)
                    .then(function (history) {
                        self.history = history;
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh response history', err.data, err.status);
                    });
            };

            this.loadPending = function () {
                if (!self.canRespond) {
                    return $q.resolve();
                }
                return WazuhSrv.pending()
                    .then(function (pending) {
                        self.pending = pending;
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh responses waiting for approval', err.data, err.status);
                    });
            };

            this.isMine = function (action) {
                return action._createdBy === AuthenticationSrv.currentUser.login;
            };

            this.review = function (action, approve) {
                action.reviewing = true;
                var call = approve ? WazuhSrv.approve(action._id, action.reviewComment) : WazuhSrv.reject(action._id, action.reviewComment);
                return call
                    .then(function (done) {
                        NotificationSrv.log('Active response ' + done.commandName + ': ' + done.status, done.status === 'Success' ? 'success' : 'warning');
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh active response approval', err.data, err.status);
                    })
                    .finally(function () {
                        action.reviewing = false;
                        $q.all([self.loadPending(), self.loadHistory()]);
                    });
            };

            this.parameterValue = function (action) {
                var values = _.values(action.parameters || {});
                return values.length > 0 ? values[0] : '';
            };

            this.respond = function (agent) {
                WazuhSrv.openResponse({
                    server: self.filter.server,
                    agents: agent ? [agent] : []
                }).then(function () {
                    self.loadHistory();
                    self.loadPending();
                });
            };

            this.refresh = function () {
                self.loading = true;
                return WazuhSrv.servers()
                    .then(function (servers) {
                        self.servers = servers;
                        if (!self.filter.server && servers.length > 0) {
                            self.filter.server = servers[0].name;
                        }
                        return $q.all([self.loadAgents(), self.loadHistory(), self.loadPending()]);
                    })
                    .catch(function (err) {
                        NotificationSrv.error('Wazuh', err.data, err.status);
                    })
                    .finally(function () {
                        self.loading = false;
                    });
            };

            this.refresh();
        });
})();
