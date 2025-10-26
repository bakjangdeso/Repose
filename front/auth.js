// 로그인 토큰 존재 여부로 탭바 노출 제어 + 보호 페이지 리다이렉트
(function () {
  const token = localStorage.getItem("rp_auth"); // 로그인 성공 시 setItem 하는 값
  const tabbar = document.getElementById("tabbar");
  if (tabbar) tabbar.hidden = !token;

  if (window.REQUIRE_AUTH && !token) {
    location.replace("login.html");
  }
})();