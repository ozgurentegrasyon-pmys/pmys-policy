from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase
from django.utils.timezone import now


class TaskResultMigrationTests(TransactionTestCase):
    def test_previous_results_are_preserved_without_fabricating_a_digest(self):
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        self.addCleanup(lambda: MigrationExecutor(connection).migrate(targets))
        old = executor.migrate([("integration", "0001_initial")]).apps
        client = old.get_model("client", "Client").objects.create(uuid="onceki")
        previous = old.get_model("integration", "AgentTask").objects.create(
            client=client,
            action="apply_policies",
            control_id="old-job",
            completed_at=now(),
            status="completed",
            result={"results": []},
        )
        current = MigrationExecutor(connection).migrate(targets).apps
        task = current.get_model("integration", "AgentTask").objects.get(pk=previous.pk)
        self.assertEqual(task.result, previous.result)
        self.assertEqual(task.completed_at, previous.completed_at)
        self.assertEqual(task.control_id, previous.control_id)
        self.assertIsNone(task.result_digest)
