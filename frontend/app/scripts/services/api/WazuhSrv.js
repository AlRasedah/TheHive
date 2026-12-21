(function () {
    'use strict';
    angular.module('theHiveServices')
        .factory('WazuhSrv', function ($http, $q, $uibModal, VersionSrv) {
            var baseUrl = './api/connector/wazuh';
            var commandsCache = null;

            function data(response) {
                return response.data;
            }

            var factory = {
                isEnabled: function () {
                    return VersionSrv.hasWazuh();
                },

                status: function () {
                    return $http.get(baseUrl + '/status').then(data);
                },

                servers: function () {
                    return $http.get(baseUrl + '/servers').then(data);
                },

                agents: function (server, search, status) {
                    return $http.get(baseUrl + '/servers/' + encodeURIComponent(server) + '/agents', {
                        params: {
                            search: search || undefined,
                            status: status || undefined
                        }
                    }).then(data);
                },

                commands: function (force) {
                    if (commandsCache && !force) {
                        return $q.resolve(commandsCache);
                    }
                    return $http.get(baseUrl + '/commands').then(function (response) {
                        commandsCache = response.data;
                        return commandsCache;
                    });
                },

                context: function (contextType, contextId) {
                    return $http.get(baseUrl + '/context/' + contextType + '/' + encodeURIComponent(contextId)).then(data);
                },

                history: function (contextId, limit) {
                    return $http.get(baseUrl + '/active-response', {
                        params: {
                            contextId: contextId || undefined,
                            limit: limit || 100
                        }
                    }).then(data);
                },

                run: function (request) {
                    return $http.post(baseUrl + '/active-response', request).then(data);
                },

                // Requests waiting for a second analyst (TH4-014)
                pending: function () {
                    return $http.get(baseUrl + '/active-response/pending').then(data);
                },

                approve: function (id, comment) {
                    return $http.post(baseUrl + '/active-response/' + encodeURIComponent(id) + '/approve', { comment: comment || undefined }).then(data);
                },

                reject: function (id, comment) {
                    return $http.post(baseUrl + '/active-response/' + encodeURIComponent(id) + '/reject', { comment: comment || undefined }).then(data);
                },

                /**
                 * Open the active response dialog.
                 *
                 * options: {
                 *   contextType: 'case' | 'alert' | 'observable' (optional)
                 *   contextId: id of the case, alert or observable (optional)
                 *   server: Wazuh server name (optional)
                 *   agents: [{id, name}] preselected agents (optional)
                 *   value: preselected value for the command parameter (optional)
                 * }
                 *
                 * Returns a promise resolved with the recorded action once the response has been run.
                 */
                openResponse: function (options) {
                    var modal = $uibModal.open({
                        templateUrl: 'views/partials/wazuh/response.modal.html',
                        controller: 'WazuhResponseModalCtrl',
                        controllerAs: '$dialog',
                        size: 'lg',
                        backdrop: 'static',
                        resolve: {
                            options: function () {
                                return options || {};
                            }
                        }
                    });
                    return modal.result;
                }
            };

            return factory;
        });
})();
