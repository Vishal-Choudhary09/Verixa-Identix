(function () {
    const form = document.getElementById("decision-form");
    if (!form) {
        return;
    }

    form.addEventListener("submit", function (event) {
        const decision = document.getElementById("decision");
        const manualVerification =
            document.getElementById("manual_id_verified");

        if (
            decision &&
            decision.value === "VERIFIED" &&
            manualVerification &&
            !manualVerification.checked
        ) {
            event.preventDefault();
            window.alert(
                "Open the uploaded ID card and confirm the manual name and USN verification before approving."
            );
            manualVerification.focus();
        }
    });
})();
