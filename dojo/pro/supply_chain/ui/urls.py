from django.urls import path

from dojo.pro.supply_chain.api import views as api_views
from dojo.pro.supply_chain.ui import views

urlpatterns = [
    path("settings/supply-chain", views.settings_page, name="pro_supply_chain_settings"),
    path("settings/supply-chain/sync", views.sync_now, name="pro_supply_chain_sync"),
    path("settings/supply-chain/evaluate", views.evaluate_now, name="pro_supply_chain_evaluate"),
    path("settings/supply-chain/license-policies", views.license_policies, name="pro_supply_chain_license_policies"),
    path("settings/supply-chain/license-policies/new", views.license_policy_add,
         name="pro_supply_chain_license_policy_add"),
    path("settings/supply-chain/license-policies/<int:pk>", views.license_policy_edit,
         name="pro_supply_chain_license_policy_edit"),
    path("settings/supply-chain/license-policies/<int:pk>/delete", views.license_policy_delete,
         name="pro_supply_chain_license_policy_delete"),
    # Pro's v2 routes (token or session; api/v2/ is left to DRF by the login middleware). Here rather than on the v2
    # router: they are not CRUD resources (the router's routes must offer list/detail GET, POST, PUT, PATCH, DELETE).
    path("api/v2/supply_chain_evaluate/", api_views.EvaluateView.as_view(), name="pro_api_supply_chain_evaluate"),
    path("api/v2/supply_chain_malicious_packages/", api_views.MaliciousPackagesView.as_view(),
         name="pro_api_supply_chain_malicious_packages"),
    path("api/v2/supply_chain_malicious_packages/<int:pk>/", api_views.MaliciousPackageView.as_view(),
         name="pro_api_supply_chain_malicious_package"),
    path("api/v2/supply_chain_malware_feed/", api_views.MalwareFeedView.as_view(),
         name="pro_api_supply_chain_malware_feed"),
    path("api/v2/supply_chain_malware_feed/<str:ecosystem>/", api_views.MalwareFeedEcosystemView.as_view(),
         name="pro_api_supply_chain_malware_feed_ecosystem"),
]
